//! Frontend-agnostic key/profile resolution: shared by the CLI and GUI so the
//! Phase 5 `--game`/`--detect` logic lives in exactly one place.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use crate::asset::{ParseInputs, Usmap};
use crate::container::pak::PakReader;
use crate::error::ProfileFault;
use crate::profile::MappingsSource;
use crate::profile::cache::RegistryCache;
use crate::profile::config::{RegistryConfig, ensure_key_matches_registry};
use crate::profile::detection::rules_match;
use crate::profile::registry::{RegistryClient, RegistryProfile};
use crate::{
    AesKey, KeyGuid, PaksmithError, ProfileStore, ResolvedProfile, display_guid,
    resolve_profile_layered,
};

/// One profile that matched a directory scan.
///
/// Marked `#[non_exhaustive]` so that adding fields in a future release is not
/// a breaking change for downstream crates.  In-crate struct literals continue
/// to work; external consumers can only construct it via functions that return
/// `Vec<DetectMatch>` (like `available_profiles`, `detect_matches`).
#[non_exhaustive]
pub struct DetectMatch {
    /// Profile id.
    pub id: String,
    /// Human-readable display name.
    pub name: String,
    /// Where the profile came from: `"local"` or `"registry"`.
    ///
    /// WIRE VOCABULARY, not a display label: since #658 this string is
    /// emitted verbatim as `source` in `paksmith profile detect --format
    /// json`. Renaming a token is a BREAKING change to that document.
    /// Shares its spelling with [`crate::ResolvedProfile::source`].
    pub source: &'static str,
}

/// Load the registry cache, degrading a corrupt/unreadable cache to `None`.
///
/// A corrupt or missing cache degrades gracefully to `None` (with a warning)
/// rather than failing the caller — the cache is optional and an auto-fetch
/// or local profiles can still proceed.
pub fn load_cache_lenient() -> Option<RegistryCache> {
    match RegistryCache::load() {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = e.to_string(), "ignoring unreadable registry cache");
            None
        }
    }
}

/// Return the current Unix timestamp in seconds.
///
/// Errors only if the system clock is before the Unix epoch (extremely
/// unlikely in practice).
pub(crate) fn now_unix() -> crate::Result<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|e| PaksmithError::InvalidArgument {
            arg: "clock",
            reason: e.to_string(),
        })
}

/// Everything a caller needs to open and decode a pak selected via
/// `--aes-key` / `--game` / `--detect`: the AES key (if any), the
/// selected profile's mappings source (#651), and its declared engine
/// version (#656).
///
/// The latter two are PARSE inputs rather than open inputs — they
/// reach `Package::read_from*_with` through
/// [`crate::asset::ReadOptions`], not the container layer — so a
/// caller that only opens (`list`/`search`) can ignore them. The
/// engine version travels as-is; `mappings` is a SOURCE:
/// [`Self::load_parse_inputs`] loads it, or a caller loads its own usmap
/// (an override, or this source via [`MappingsSource::load`]) and
/// passes it to [`Self::parse_inputs`].
///
/// Marked `#[non_exhaustive]` (like [`DetectMatch`]) so future fields —
/// e.g. more profile-carried open state — are not breaking changes;
/// external consumers construct it only via [`resolve_pak_context`]
/// (or, in tests, `for_test`). `engine_version` is the first field added
/// under that allowance.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct PakOpenContext {
    /// Resolved AES key: explicit `--aes-key` wins; otherwise the
    /// profile's key store via footer-GUID lookup. `None` when no
    /// selector produced one.
    pub key: Option<AesKey>,
    /// The selected profile's mappings source. `None` when no profile
    /// was selected, the profile carries none, or the profile came from
    /// the remote registry (registry profiles cannot carry mappings —
    /// see [`MappingsSource`]). Call sites give an explicit
    /// `--mappings` argument precedence over this.
    pub mappings: Option<MappingsSource>,
    /// The selected profile's declared engine version, parsed
    /// leniently (#656): an unparsable string degrades to `None` with
    /// a warning, never an error — registry-authored strings are
    /// untrusted input, and one bad value must not fail an open.
    ///
    /// UNLIKE [`Self::mappings`], a REGISTRY profile can supply this:
    /// `RegistryProfile` has carried `engine_version` since the
    /// registry shipped, so this is the first profile-borne parse
    /// input that survives the local/registry split. Feeds
    /// [`crate::asset::AssetContext::engine_version_hint`].
    pub engine_version: Option<crate::asset::UeVersion>,
}

impl PakOpenContext {
    /// Pair `mappings`, which the caller resolved itself, with this
    /// context's engine version. Never reads [`Self::mappings`], so a
    /// caller's own override (the CLI's `--mappings`) keeps precedence.
    #[must_use]
    pub fn parse_inputs(&self, mappings: Option<Arc<Usmap>>) -> ParseInputs {
        ParseInputs {
            mappings,
            engine_version_hint: self.engine_version,
        }
    }

    /// Load [`Self::mappings`], if any, and pair it with this context's
    /// engine version. Blocking I/O: load once and hold the result for the
    /// archive's lifetime.
    ///
    /// # Errors
    ///
    /// [`MappingsSource::load`]'s errors, unwrapped.
    pub fn load_parse_inputs(&self) -> crate::Result<ParseInputs> {
        let usmap = self
            .mappings
            .as_ref()
            .map(MappingsSource::load)
            .transpose()?;
        Ok(self.parse_inputs(usmap.map(Arc::new)))
    }

    /// The message a frontend shows when [`Self::load_parse_inputs`] fails
    /// with `err`: [`MappingsSource::load_failure_message`] for this context's
    /// source. Only that load can fail there, so without a source this is
    /// `err`'s own message.
    #[must_use]
    pub fn load_failure_message(&self, err: &PaksmithError) -> String {
        self.mappings
            .as_ref()
            .map_or_else(|| err.to_string(), |m| m.load_failure_message(err))
    }

    /// A context with the given fields, for frontend tests that cannot reach
    /// [`resolve_pak_context`] without reading the user's profile store.
    #[cfg(feature = "__test_utils")]
    #[must_use]
    pub fn for_test(
        key: Option<AesKey>,
        mappings: Option<MappingsSource>,
        engine_version: Option<crate::asset::UeVersion>,
    ) -> Self {
        Self {
            key,
            mappings,
            engine_version,
        }
    }
}

/// Resolve the AES key for a pak: `--aes-key` (wins) > `--game` (explicit id) >
/// `--detect` (auto-detect from an install dir). `None` when no selector is set.
///
/// Thin delegate over [`resolve_pak_context`] that keeps the pre-#651
/// key-only signature for callers that consume neither parse input.
///
/// # Errors
///
/// See [`resolve_pak_context`].
pub async fn resolve_pak_key(
    path: &Path,
    aes_key: Option<&AesKey>,
    game: Option<&str>,
    detect: Option<&Path>,
) -> crate::Result<Option<AesKey>> {
    Ok(resolve_pak_context(path, aes_key, game, detect).await?.key)
}

/// Resolve the full [`PakOpenContext`]: the key plus the profile's
/// parse inputs — its mappings source (#651) and declared engine
/// version (#656).
///
/// Key precedence is unchanged from the pre-#651 `resolve_pak_key`:
/// `--aes-key` (wins) > `--game` (explicit id) > `--detect`. The parse
/// inputs come from the selected profile's `mappings` and
/// `engine_version` fields — and BOTH are resolved even when
/// `--aes-key` short-circuits the KEY lookup: an explicit key must not
/// silently drop them.
///
/// In the `--aes-key` combination, `--game` keeps its hard contract
/// (the named id must exist — locally or in the CACHED registry doc —
/// or the resolution fails with `ProfileNotFound`, exactly as it does
/// without `--aes-key`; a typo'd `--game` must never silently produce
/// a run stripped of its parse inputs), while `--detect` stays
/// best-effort (warn + `None` on no-unique-match — detection is
/// probabilistic, and pre-#651 this path never ran it at all).
/// `--aes-key` alone still performs zero
/// profile I/O, and no `--aes-key` combination touches the pak footer
/// or the network — a registry-only id must already be cached
/// (`profile fetch`) to be recognized here.
///
/// This fn is `async` so the GUI can `.await` it inside `iced::Task::perform`
/// (Iced runs on tokio — a `block_on` there would panic). The CLI wraps it in
/// its existing synchronous `block_on`.
#[tracing::instrument(
    level = "debug",
    name = "profile_resolve",
    skip_all,
    fields(path = path.display().to_string())
)]
pub async fn resolve_pak_context(
    path: &Path,
    aes_key: Option<&AesKey>,
    game: Option<&str>,
    detect: Option<&Path>,
) -> crate::Result<PakOpenContext> {
    if let Some(k) = aes_key {
        return explicit_key_context(k, game, detect);
    }
    let Some(id) = selected_id(game, detect)? else {
        return Ok(ProfileParseSources::default().into_context(None));
    };
    let store = ProfileStore::load()?;
    let pak_guid = PakReader::read_footer_guid(path)?;
    let profile = selected_profile(&store, &id).await?;
    Ok(profile
        .inputs
        .into_context(resolve_within(&profile.keys, &id, pak_guid)?))
}

/// The profile id `--game` or `--detect` selects: `--game` wins, `--detect`
/// needs a directory and one detection match, and neither gives `None`.
fn selected_id(game: Option<&str>, detect: Option<&Path>) -> crate::Result<Option<String>> {
    if let Some(g) = game {
        if detect.is_some() {
            tracing::debug!("--game overrides --detect");
        }
        return Ok(Some(g.to_string()));
    }
    let Some(dir) = detect else {
        return Ok(None);
    };
    if !dir.is_dir() {
        return Err(PaksmithError::InvalidArgument {
            arg: "--detect",
            reason: format!("not a directory: {}", dir.display()),
        });
    }
    unique_detect_id(detect_matches(dir)?, dir).map(Some)
}

/// A selected profile's keys and the parse inputs it contributes.
struct SelectedProfile {
    keys: BTreeMap<KeyGuid, AesKey>,
    inputs: ProfileParseSources,
}

/// The profile `id` names: from the local store with no network, otherwise
/// from the registry cache, fetched first when it is missing, stale or lacks
/// `id`. A failed fetch only warns, leaving the cache as it was.
async fn selected_profile(store: &ProfileStore, id: &str) -> crate::Result<SelectedProfile> {
    if store.profiles.contains_key(id) {
        return selected_profile_in(store, None, id);
    }
    let mut cache = load_cache_lenient();
    let cfg = RegistryConfig::load()?;
    let now = now_unix()?;
    if needs_fetch(cache.as_ref(), id, now, cfg.staleness_hours) {
        match try_fetch(&cfg, now).await {
            Ok(fetched) => {
                // Best-effort save; don't propagate a save error.
                if let Err(e) = fetched.save() {
                    tracing::warn!(error = e.to_string(), "registry cache not saved");
                }
                cache = Some(fetched);
            }
            Err(e) => {
                tracing::warn!(
                    error = e.to_string(),
                    "registry fetch failed; using cached profiles if available"
                );
            }
        }
    }
    selected_profile_in(store, cache.as_ref(), id)
}

/// Whether [`selected_profile`] fetches the registry before looking `id` up:
/// when there is no cache, it is stale at `now`, or it lacks `id`.
fn needs_fetch(cache: Option<&RegistryCache>, id: &str, now: u64, staleness_hours: u64) -> bool {
    cache.is_none_or(|c| c.is_stale(now, staleness_hours) || c.get(id).is_none())
}

/// The profile `id` names in `store`, else in `cache`, with no network.
///
/// # Errors
///
/// `ProfileNotFound` when neither holds `id`.
fn selected_profile_in(
    store: &ProfileStore,
    cache: Option<&RegistryCache>,
    id: &str,
) -> crate::Result<SelectedProfile> {
    resolve_profile_layered(store, cache, id)
        .map(|p| SelectedProfile {
            keys: p.keys().clone(),
            inputs: ProfileParseSources::from_resolved(&p, id),
        })
        .ok_or_else(|| PaksmithError::Profile {
            fault: ProfileFault::ProfileNotFound { id: id.to_string() },
        })
}

/// What a set of archives selected by `--aes-key` / `--game` / `--detect`
/// opens and decodes with: the keys, resolved once for the run, and the
/// selected profile's parse inputs. Path-free, unlike [`PakOpenContext`]:
/// [`Self::key_for`] answers per archive, given its key GUID.
///
/// `Debug` shows no key material: [`AesKey`]'s `Debug` is redacted.
///
/// Marked `#[non_exhaustive]`; external consumers construct it only via
/// [`resolve_set_context`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct SetOpenContext {
    keys: SetKeys,
    /// The selected profile's mappings source, as
    /// [`PakOpenContext::mappings`].
    pub mappings: Option<MappingsSource>,
    /// The selected profile's declared engine version, as
    /// [`PakOpenContext::engine_version`].
    pub engine_version: Option<crate::asset::UeVersion>,
}

/// Where [`SetOpenContext::key_for`] finds a key.
#[derive(Clone, Debug)]
enum SetKeys {
    /// `--aes-key`: one key for every archive.
    Explicit(AesKey),
    /// The selected profile's keys.
    Profile {
        id: String,
        keys: BTreeMap<KeyGuid, AesKey>,
    },
    /// No selector.
    Unkeyed,
}

impl SetOpenContext {
    /// The key for an archive whose key GUID is `guid` (`None` before pak
    /// v7): the explicit key whatever the GUID; none when no selector was
    /// given or the profile has no keys; otherwise the profile's key for
    /// `guid`, else its key for the zero GUID.
    ///
    /// # Errors
    ///
    /// [`ProfileFault::NoKeyForGuid`] when the profile has keys but none
    /// for `guid` or the zero GUID. The archive may still open without a
    /// key, if its index is not encrypted.
    pub fn key_for(&self, guid: Option<[u8; 16]>) -> crate::Result<Option<AesKey>> {
        match &self.keys {
            SetKeys::Explicit(key) => Ok(Some(key.clone())),
            SetKeys::Profile { id, keys } => resolve_within(keys, id, guid),
            SetKeys::Unkeyed => Ok(None),
        }
    }

    /// Pair `mappings`, which the caller resolved itself, with this
    /// context's engine version, as [`PakOpenContext::parse_inputs`].
    #[must_use]
    pub fn parse_inputs(&self, mappings: Option<Arc<Usmap>>) -> ParseInputs {
        ParseInputs {
            mappings,
            engine_version_hint: self.engine_version,
        }
    }
}

/// Resolve a [`SetOpenContext`] once for a run over several archives,
/// reading none of them.
///
/// The selectors and their failures are [`resolve_pak_context`]'s:
/// `--aes-key` wins and still takes the parse inputs of the profile
/// `--game` names (which must exist) or `--detect` finds (best-effort),
/// with no network; otherwise `--game` beats `--detect`, a local profile
/// needs no network, and an id that isn't local is looked up in the
/// registry cache, fetched first when it is stale or lacks the id.
///
/// # Errors
///
/// As [`resolve_pak_context`], less its pak-footer errors: an unknown id is
/// [`ProfileFault::ProfileNotFound`]; a `--detect` that isn't a directory
/// or doesn't match one profile, and a store that won't load, fail too.
#[tracing::instrument(level = "debug", name = "profile_resolve", skip_all)]
pub async fn resolve_set_context(
    aes_key: Option<&AesKey>,
    game: Option<&str>,
    detect: Option<&Path>,
) -> crate::Result<SetOpenContext> {
    if let Some(k) = aes_key {
        let ctx = explicit_key_context(k, game, detect)?;
        return Ok(SetOpenContext {
            keys: SetKeys::Explicit(k.clone()),
            mappings: ctx.mappings,
            engine_version: ctx.engine_version,
        });
    }
    let Some(id) = selected_id(game, detect)? else {
        return Ok(ProfileParseSources::default().into_set_context(SetKeys::Unkeyed));
    };
    let store = ProfileStore::load()?;
    let profile = selected_profile(&store, &id).await?;
    Ok(profile.into_set_context(id))
}

impl SelectedProfile {
    /// The set context for this profile, selected as `id`.
    fn into_set_context(self, id: String) -> SetOpenContext {
        self.inputs.into_set_context(SetKeys::Profile {
            id,
            keys: self.keys,
        })
    }
}

/// A profile-paks selection (issue #655): the profile id plus its
/// `pak_paths` glob patterns, verbatim from the local store.
///
/// Path-free — unlike [`PakOpenContext`] this never reads a pak footer;
/// it answers "which archives does this profile name?", not "which key
/// opens this pak?". Pattern expansion (globbing, `--detect`-relative
/// joining) is the caller's job: core stores the patterns as opaque
/// strings and does no matching.
///
/// Marked `#[non_exhaustive]` (like [`PakOpenContext`]) so future
/// fields are not breaking; external consumers construct it only via
/// [`profile_pak_patterns`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ProfilePaks {
    /// The selected profile id (explicit `--game`, or the unique
    /// `--detect` match).
    pub id: String,
    /// The profile's `pak_paths` patterns, order preserved. Never empty
    /// — an empty list faults as [`ProfileFault::NoPakPaths`] instead.
    pub patterns: Vec<String>,
}

/// Resolve the profile-paks selection for `--game`/`--detect` (issue
/// #655): which profile, and which `pak_paths` patterns.
///
/// No network, ever — a registry-only id must already be cached
/// (`profile fetch`), and since
/// [`crate::profile::registry::RegistryProfile`] cannot carry
/// `pak_paths` (see [`MappingsSource`]'s registry note) a fetch could
/// never help: registry-sourced selections always fault as
/// [`ProfileFault::NoPakPaths`]. Precedence mirrors
/// [`resolve_pak_context`]: `--game` wins over `--detect`; `--detect`
/// requires an existing directory and a unique detection match.
///
/// # Errors
///
/// [`crate::PaksmithError::InvalidArgument`] when neither selector is
/// given or the `--detect` dir is not a directory;
/// [`ProfileFault::ProfileNotFound`] for an unknown id;
/// [`ProfileFault::DetectionNoMatch`] / [`ProfileFault::DetectionAmbiguous`]
/// per the `--detect` 0/1/many policy; [`ProfileFault::NoPakPaths`]
/// when the selected profile records no patterns.
pub fn profile_pak_patterns(
    game: Option<&str>,
    detect: Option<&Path>,
) -> crate::Result<ProfilePaks> {
    let store = ProfileStore::load()?;
    let cache = load_cache_lenient();
    profile_pak_patterns_in(&store, cache.as_ref(), game, detect)
}

/// Store-parameterized core of [`profile_pak_patterns`] (unit-testable,
/// no env reads beyond detection's bounded filesystem checks).
fn profile_pak_patterns_in(
    store: &ProfileStore,
    cache: Option<&RegistryCache>,
    game: Option<&str>,
    detect: Option<&Path>,
) -> crate::Result<ProfilePaks> {
    let id: String = if let Some(g) = game {
        if detect.is_some() {
            tracing::debug!("--game overrides --detect");
        }
        g.to_string()
    } else if let Some(dir) = detect {
        if !dir.is_dir() {
            return Err(PaksmithError::InvalidArgument {
                arg: "--detect",
                reason: format!("not a directory: {}", dir.display()),
            });
        }
        unique_detect_id(detect_in(store, cache, dir), dir)?
    } else {
        return Err(PaksmithError::InvalidArgument {
            arg: "--game/--detect",
            reason: "a profile selector is required when no pak path is given".to_string(),
        });
    };

    let patterns = match resolve_profile_layered(store, cache, &id) {
        Some(ResolvedProfile::Local(p)) => p.pak_paths.clone(),
        // RegistryProfile has no pak_paths field — a cached registry id
        // is a valid selection that cannot name archives.
        Some(ResolvedProfile::Registry(_)) => Vec::new(),
        None => {
            return Err(PaksmithError::Profile {
                fault: ProfileFault::ProfileNotFound { id },
            });
        }
    };
    if patterns.is_empty() {
        return Err(PaksmithError::Profile {
            fault: ProfileFault::NoPakPaths { id },
        });
    }
    Ok(ProfilePaks { id, patterns })
}

/// The unique profile id from a detection sweep, or the typed fault the
/// `--detect` contract specifies: zero matches → `DetectionNoMatch`,
/// more than one → `DetectionAmbiguous` (ids listed by [`ambiguous_ids`]).
/// The single 0/1/many policy shared by key resolution and the
/// `--aes-key` best-effort mappings path.
fn unique_detect_id(mut matches: Vec<DetectMatch>, dir: &Path) -> crate::Result<String> {
    match matches.len() {
        1 => Ok(matches.remove(0).id),
        0 => Err(PaksmithError::Profile {
            fault: ProfileFault::DetectionNoMatch {
                dir: dir.display().to_string(),
            },
        }),
        _ => Err(PaksmithError::Profile {
            fault: ProfileFault::DetectionAmbiguous {
                dir: dir.display().to_string(),
                ids: ambiguous_ids(&matches),
            },
        }),
    }
}

/// How many matched ids [`ambiguous_ids`] lists before counting the rest.
const MAX_AMBIGUOUS_IDS_LISTED: usize = 8;

/// The first [`MAX_AMBIGUOUS_IDS_LISTED`] matched ids, each clamped and
/// joined with `", "`, then `"… and N more"` for any beyond them. Matches
/// come from the local store, which has no profile-count cap, and from the
/// registry (up to `MAX_PROFILES`, ids up to `MAX_STR` bytes); the message
/// stays a few hundred chars however many there are.
fn ambiguous_ids(matches: &[DetectMatch]) -> String {
    let listed = matches
        .iter()
        .take(MAX_AMBIGUOUS_IDS_LISTED)
        .map(|m| crate::untrusted::clamp(&m.id))
        .collect::<Vec<_>>()
        .join(", ");
    match matches.len().saturating_sub(MAX_AMBIGUOUS_IDS_LISTED) {
        0 => listed,
        rest => format!("{listed}, … and {rest} more"),
    }
}

/// The `--aes-key` branch of [`resolve_pak_context`]: the explicit key
/// wins, but the selected profile still supplies its parse inputs.
///
/// #651/#656: an explicit key must not silently drop the profile's
/// mappings or engine version (see [`resolve_pak_context`]'s doc for
/// the per-selector contract). No pak-footer read and no network on
/// any `--aes-key` combination.
fn explicit_key_context(
    key: &AesKey,
    game: Option<&str>,
    detect: Option<&Path>,
) -> crate::Result<PakOpenContext> {
    if game.is_some() {
        tracing::debug!("--aes-key overrides --game");
    } else if detect.is_some() {
        tracing::debug!("--aes-key overrides --detect");
    }
    let inputs = if let Some(g) = game {
        if detect.is_some() {
            tracing::debug!("--game overrides --detect");
        }
        // HARD: same contract as keyed resolution — the named id must
        // exist (store errors propagate; unknown id is
        // `ProfileNotFound`).
        let store = ProfileStore::load()?;
        let cache = load_cache_lenient();
        named_profile_inputs_in(&store, cache.as_ref(), g)?
    } else if let Some(dir) = detect {
        // Best-effort: detection is probabilistic, so store or
        // detection problems degrade to no inputs with a warning.
        match ProfileStore::load() {
            Ok(store) => {
                let cache = load_cache_lenient();
                detect_profile_inputs_in(&store, cache.as_ref(), dir)
            }
            Err(e) => {
                tracing::warn!(
                    error = e.to_string(),
                    "profile store unreadable; --aes-key set, continuing \
                     without profile parse inputs"
                );
                ProfileParseSources::default()
            }
        }
    } else {
        ProfileParseSources::default()
    };
    Ok(PakOpenContext {
        key: Some(key.clone()),
        mappings: inputs.mappings,
        engine_version: inputs.engine_version,
    })
}

/// HARD `--game` parse-inputs lookup for the `--aes-key` path (#651,
/// store-parameterized so it is unit-testable): a local profile yields
/// its mappings AND engine version; a CACHED registry id is a valid
/// selection that yields its engine version but no mappings (see
/// [`MappingsSource`]'s registry note); an unknown id is
/// `ProfileNotFound`, exactly as in keyed resolution. No network — a
/// registry-only id must already be cached (`profile fetch`).
fn named_profile_inputs_in(
    store: &ProfileStore,
    cache: Option<&RegistryCache>,
    id: &str,
) -> crate::Result<ProfileParseSources> {
    selected_profile_in(store, cache, id).map(|p| p.inputs)
}

/// The parse-affecting state a selected profile contributes (#651
/// mappings, #656 engine version).
///
/// [`ProfileParseSources::from_resolved`] is the SINGLE place that maps
/// a resolved profile to these, so the `--aes-key` and keyed paths
/// cannot drift and the next profile-borne parse input is a field here
/// rather than another arm to remember in two files.
#[derive(Clone, Debug, Default)]
struct ProfileParseSources {
    mappings: Option<MappingsSource>,
    engine_version: Option<crate::asset::UeVersion>,
}

impl ProfileParseSources {
    /// Map a resolved profile to its parse inputs.
    ///
    /// Registry profiles carry no mappings (`RegistryProfile` has no
    /// such field — see [`MappingsSource`]'s registry note) but DO
    /// carry `engine_version`: it is the one parse input that survives
    /// the local/registry split (#656).
    fn from_resolved(profile: &ResolvedProfile<'_>, id: &str) -> Self {
        Self {
            // Only `mappings` differs: a registry profile structurally cannot
            // carry one (see `MappingsSource`'s registry note). The explicit
            // match is what keeps that asymmetry visible.
            mappings: match profile {
                ResolvedProfile::Local(p) => p.mappings.clone(),
                ResolvedProfile::Registry(_) => None,
            },
            engine_version: parse_engine_version(profile.engine_version(), id),
        }
    }

    /// Pair these inputs with an already-resolved key to form the
    /// pak-open context.
    ///
    /// The single place the context's fields are assembled, for the
    /// same reason [`Self::from_resolved`] is the single mapper: the
    /// next profile-borne parse input becomes a field on this struct
    /// rather than a fourth thing to remember at four call sites.
    fn into_context(self, key: Option<AesKey>) -> PakOpenContext {
        PakOpenContext {
            key,
            mappings: self.mappings,
            engine_version: self.engine_version,
        }
    }

    /// Pair these inputs with a set's keys, as [`Self::into_context`] does
    /// with one archive's key.
    fn into_set_context(self, keys: SetKeys) -> SetOpenContext {
        SetOpenContext {
            keys,
            mappings: self.mappings,
            engine_version: self.engine_version,
        }
    }
}

/// Parse a profile's stored `engine_version` leniently (#656).
///
/// Never errors: the string may be hand-edited or registry-authored
/// (untrusted), and a malformed value must degrade to "no hint" — the
/// parse then behaves exactly as it did before hints existed — rather
/// than failing an open the user could not otherwise explain.
fn parse_engine_version(raw: Option<&str>, id: &str) -> Option<crate::asset::UeVersion> {
    let raw = raw?;
    let parsed = crate::asset::UeVersion::parse_lenient(raw);
    if parsed.is_none() {
        tracing::warn!(
            profile = id,
            value = raw,
            "profile engine_version is not a `major.minor[.patch]` version \
             (e.g. \"5.3\"); continuing without an engine-version hint"
        );
    }
    parsed
}

/// Best-effort `--detect` parse-inputs lookup for the `--aes-key` path
/// (store-parameterized, unit-testable): the unique `detect_in` match's
/// parse inputs; anything else (zero or ambiguous matches) degrades to
/// the empty set with a warning.
fn detect_profile_inputs_in(
    store: &ProfileStore,
    cache: Option<&RegistryCache>,
    dir: &Path,
) -> ProfileParseSources {
    match unique_detect_id(detect_in(store, cache, dir), dir) {
        // LAYERED, not local-only: `detect_in` matches cached registry
        // profiles too, and a registry profile carries `engine_version`
        // (#656). Looking only at the local store would silently drop
        // the hint for exactly the registry-shipped detect rules that
        // make auto-detection work out of the box.
        Ok(id) => profile_inputs_in(store, cache, &id),
        Err(e) => {
            tracing::warn!(
                error = e.to_string(),
                "--detect found no unique profile; --aes-key set, continuing \
                 without profile parse inputs"
            );
            ProfileParseSources::default()
        }
    }
}

/// The parse inputs for `id` across the local store and the registry
/// cache (local wins), or the empty set if neither has it.
///
/// The same lookup as [`named_profile_inputs_in`] with the miss
/// swallowed — which is precisely the `--game`-vs-`--detect`
/// difference, a typo'd explicit id being loud where a failed
/// auto-detect is not.
fn profile_inputs_in(
    store: &ProfileStore,
    cache: Option<&RegistryCache>,
    id: &str,
) -> ProfileParseSources {
    named_profile_inputs_in(store, cache, id).unwrap_or_default()
}

/// Fetch the registry and wrap the result in a [`RegistryCache`].
async fn try_fetch(cfg: &RegistryConfig, now: u64) -> crate::Result<RegistryCache> {
    ensure_key_matches_registry(&cfg.url, &cfg.public_key_hex)?;
    let client = RegistryClient::new()?;
    let doc = client.fetch(&cfg.url, &cfg.public_key_hex).await?;
    Ok(RegistryCache {
        fetched_at_unix: now,
        doc,
    })
}

/// Resolve the AES key for `pak_guid` from a `BTreeMap<KeyGuid, AesKey>`.
///
/// An EMPTY key map is `Ok(None)`: the profile configures no keys at all
/// (legitimate since #651 — a mappings-only profile for an unencrypted
/// game), matching `resolve_key_in`'s `None` for an empty map; an encrypted
/// pak then fails loudly downstream at `PakReader::open`. A POPULATED
/// map resolves exact GUID match → zero-default (`KeyGuid::ZERO`) →
/// `NoKeyForGuid` error (a genuine key/GUID mismatch — here this wrapper
/// diverges from the shared rule: `resolve_key_in` stays `None`, this
/// path errors).
fn resolve_within(
    keys: &BTreeMap<KeyGuid, AesKey>,
    id: &str,
    pak_guid: Option<[u8; 16]>,
) -> crate::Result<Option<AesKey>> {
    if keys.is_empty() {
        return Ok(None);
    }
    let key = crate::profile::resolve_key_in(keys, pak_guid.as_ref()).ok_or_else(|| {
        PaksmithError::Profile {
            fault: ProfileFault::NoKeyForGuid {
                id: id.to_string(),
                guid: display_guid(pak_guid),
            },
        }
    })?;
    Ok(Some(key.clone()))
}

/// Return all profiles available for selection: all local profiles first
/// (source `"local"`), then cached registry profiles whose id is NOT a local
/// id AND has not already been emitted (source `"registry"`).  Unlike
/// `detect_in`, this function does NOT filter by detect rules — every known
/// profile is listed regardless of whether it has a matching installation
/// directory. It lists each ID once, though: a registry document may repeat
/// one, and the GUI's profile list keys on id.
///
/// Loads `ProfileStore` + the registry cache (degrading a missing/corrupt
/// cache to `None`) and delegates to the pure `available_in` helper.
///
/// # Errors
///
/// Propagates `ProfileStore::load` errors only. Registry-cache failures are
/// downgraded to `None` (with a warning).
pub fn available_profiles() -> crate::Result<Vec<DetectMatch>> {
    let store = ProfileStore::load()?;
    let cache = load_cache_lenient();
    Ok(available_in(&store, cache.as_ref()))
}

/// Pure: list all profiles from `store` (local) then from `cache` whose id is
/// NOT already in `store` and NOT a repeat of an earlier registry id — TWO
/// rules, both owned by [`unshadowed_registry`]. No detect-rule filtering.
///
/// Emission order: local profiles first (BTreeMap iteration = alphabetical),
/// then unshadowed registry profiles in their doc order.
///
/// The CLI's `profile list` implements the same two rules independently
/// (`commands/profile.rs::profile_rows`), because it needs `engine_version`
/// and `key_count`, which [`DetectMatch`] does not carry. If either side
/// changes precedence, `profile list` and `profile detect` start disagreeing
/// about which profile answers for an id — change them together.
pub(crate) fn available_in(
    store: &ProfileStore,
    cache: Option<&RegistryCache>,
) -> Vec<DetectMatch> {
    let mut out = Vec::new();
    for (id, p) in &store.profiles {
        out.push(DetectMatch {
            id: id.clone(),
            name: p.name.clone(),
            source: "local",
        });
    }
    let Some(c) = cache else { return out };
    for p in unshadowed_registry(store, c) {
        out.push(DetectMatch {
            id: p.id.clone(),
            name: p.name.clone(),
            source: "registry",
        });
    }
    out
}

/// Detect which stored/cached profiles match `dir` (loads store + cache, then
/// delegates to the pure `detect_in`).
pub fn detect_matches(dir: &Path) -> crate::Result<Vec<DetectMatch>> {
    let store = ProfileStore::load()?;
    let cache = load_cache_lenient();
    Ok(detect_in(&store, cache.as_ref(), dir))
}

/// Pure detection over an already-loaded store + cache — no env reads, no I/O
/// beyond `rules_match`'s bounded filesystem checks. Local profiles are emitted
/// first and shadow a cached registry entry of the same id (match or not). Only
/// profiles that carry detect rules can match. This is the unit-tested core.
///
/// A registry id repeated within one document is evaluated ONLY at its first
/// occurrence, because [`unshadowed_registry`] consumes the id at candidate
/// selection. So a later copy's rules never fire, even if the first copy
/// carries none — deliberately, since resolution would hand back the first
/// copy's key regardless.
pub(crate) fn detect_in(
    store: &ProfileStore,
    cache: Option<&RegistryCache>,
    dir: &Path,
) -> Vec<DetectMatch> {
    let mut out = Vec::new();
    for (id, p) in &store.profiles {
        let Some(rules) = &p.detect else { continue };
        if rules_match(dir, rules) {
            out.push(DetectMatch {
                id: id.clone(),
                name: p.name.clone(),
                source: "local",
            });
        }
    }
    let Some(c) = cache else { return out };
    for p in unshadowed_registry(store, c) {
        let Some(rules) = &p.detect else { continue };
        if rules_match(dir, rules) {
            out.push(DetectMatch {
                id: p.id.clone(),
                name: p.name.clone(),
                source: "registry",
            });
        }
    }
    out
}

/// Registry profiles that survive layering: not shadowed by a local id, and
/// not a repeat of an earlier registry id.
///
/// TWO rules, because a registry document can violate uniqueness by itself —
/// `validate_caps` bounds the profile count and the string lengths but never
/// checks that ids are distinct. First occurrence wins, matching
/// [`RegistryCache::get`]'s `.find()`, so every layered view answers with the
/// same profile.
///
/// Shared rather than repeated: both callers feed id-keyed collections that
/// reach a machine interface — `available_in` the GUI's profile list, and
/// `detect_in` the `matches` array of `paksmith profile detect --format json`
/// (#658). A duplicate there is not cosmetic: `--detect` requires exactly one
/// match, so a repeated id used to fail with `matched multiple game profiles:
/// dup, dup`.
///
/// Note what that old error was and was not. When the copies are IDENTICAL it
/// was a false positive — a profile reported ambiguous with itself, whose
/// suggested remedy `--game dup` would have worked. When they DIFFER it was a
/// true positive, and collapsing them is a deliberate trade: resolution has
/// always answered with the first copy (`RegistryCache::get` is a `.find()`),
/// so surfacing the second only ever offered a choice that could not be
/// honoured. Nothing checks id uniqueness — `validate_caps` bounds the profile
/// count and string lengths, not distinctness — so a document carrying two
/// entries with different names, keys AND rules under one id is accepted.
///
/// Because the id is consumed HERE, at candidate selection, only the first
/// copy's rules are ever evaluated by `detect_in`. That is the point rather
/// than an accident: matching on a later copy's rules and then decrypting with
/// the first copy's key is the confusion this replaced.
fn unshadowed_registry<'a>(
    store: &'a ProfileStore,
    cache: &'a RegistryCache,
) -> impl Iterator<Item = &'a RegistryProfile> {
    // TWO separate sets, because the two drop rules must not share a branch:
    // seeding one set with the local ids made the ordinary local-shadows-
    // registry path — which `hint_read_only_then_not_found` actively tells
    // users to create — fire the "repeats a profile id" warn for a document
    // that repeats nothing.
    let mut seen_registry: BTreeSet<&'a str> = BTreeSet::new();
    let mut warned: BTreeSet<&'a str> = BTreeSet::new();
    cache.doc.profiles.iter().filter(move |p| {
        if !seen_registry.insert(p.id.as_str()) {
            // A genuine intra-document repeat. Warn once per distinct id (a
            // hostile document can carry ~10k entries under one id, and one
            // line per occurrence would be its own flooding primitive), and
            // only when the id is not ALSO locally shadowed — there the local
            // profile wins, nothing registry-side is kept, and "keeping the
            // first occurrence" would be false.
            //
            // Reach: this warn fires wherever `detect_in`/`available_in`
            // run — every `--detect` resolution (the global flag on any
            // container command; the Profile dispatch arm forwards `format`
            // and `quiet` but drops the selector globals
            // `--aes-key`/`--game`/`--detect`, so `--detect … profile <cmd>`
            // is inert; the
            // `profile detect` subcommand; the GUI's install-dir open flow,
            // which reaches the same branch through `resolve_pak_context`;
            // pak_paths expansion; and parse-input resolution) plus the
            // GUI's profile list, whose loader runs no detection and warns
            // whenever it loads over such a cache. It does NOT fire from
            // `profile list`, which dedupes the same repeat SILENTLY in its
            // own copy
            // (`commands/profile.rs::profile_rows`), and
            // `show`/`--game` resolve via `RegistryCache::get`'s `.find()`,
            // which never iterates far enough to notice one. The cross-check
            // that needs no warn is `fetch.profile_count` (raw document count)
            // against the number of `source: "registry"` rows `list` returns —
            // NOT `list`'s total, which counts local rows too. Any gap is
            // entries collapsed by shadowing or repetition; the counts alone
            // cannot say which.
            if !store.profiles.contains_key(p.id.as_str()) && warned.insert(p.id.as_str()) {
                tracing::warn!(
                    id = p.id.clone(),
                    "registry document repeats a profile id; keeping the first occurrence"
                );
            }
            return false;
        }
        // Locally shadowed: drop SILENTLY. This is the designed precedence
        // mechanism, was silent before the dedupe existed, and the document
        // did nothing wrong.
        !store.profiles.contains_key(p.id.as_str())
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::GameProfile;
    use crate::profile::detection::DetectRules;

    fn context(mappings: Option<MappingsSource>, engine: &str) -> PakOpenContext {
        let engine_version = crate::asset::UeVersion::parse_lenient(engine);
        assert!(
            engine_version.is_some(),
            "fixture version {engine:?} must parse"
        );
        PakOpenContext {
            key: None,
            mappings,
            engine_version,
        }
    }

    /// The caller's usmap is used as given and the source is never read, so
    /// the CLI's explicit `--mappings` keeps its precedence.
    #[test]
    fn parse_inputs_uses_the_callers_usmap_not_the_source() {
        let ctx = context(
            Some(MappingsSource::Path(
                crate::asset::mappings::hero_usmap_fixture(),
            )),
            "5.3",
        );
        let usmap = std::sync::Arc::new(crate::asset::Usmap::default());

        let inputs = ctx.parse_inputs(Some(usmap.clone()));
        assert!(
            inputs
                .mappings
                .is_some_and(|m| std::sync::Arc::ptr_eq(&m, &usmap))
        );
        assert_eq!(inputs.engine_version_hint, ctx.engine_version);
        assert!(ctx.parse_inputs(None).mappings.is_none());
    }

    #[test]
    fn load_parse_inputs_loads_the_source_and_keeps_the_hint() {
        let ctx = context(
            Some(MappingsSource::Path(
                crate::asset::mappings::hero_usmap_fixture(),
            )),
            "5.3",
        );
        let inputs = ctx.load_parse_inputs().unwrap();
        assert!(
            inputs
                .mappings
                .is_some_and(|m| m.schemas.contains_key("Hero"))
        );
        assert_eq!(inputs.engine_version_hint, ctx.engine_version);
    }

    #[test]
    fn load_parse_inputs_without_a_source_keeps_the_hint() {
        let ctx = context(None, "4.27");
        let inputs = ctx.load_parse_inputs().unwrap();
        assert!(inputs.mappings.is_none());
        assert_eq!(inputs.engine_version_hint, ctx.engine_version);
    }

    #[test]
    fn load_failure_message_renders_the_contexts_mappings_failure() {
        let err = PaksmithError::Io(std::io::Error::other("gone"));
        let source = MappingsSource::Path("x.usmap".into());
        assert_eq!(
            context(Some(source.clone()), "5.3").load_failure_message(&err),
            source.load_failure_message(&err)
        );
        assert_eq!(context(None, "5.3").load_failure_message(&err), "gone");
    }

    #[test]
    fn load_parse_inputs_surfaces_the_loader_error_unwrapped() {
        let path = std::path::PathBuf::from("/nonexistent/x.usmap");
        let err = context(Some(MappingsSource::Path(path.clone())), "5.3")
            .load_parse_inputs()
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            crate::asset::Usmap::from_path(&path)
                .unwrap_err()
                .to_string()
        );
    }

    #[tracing_test::traced_test]
    #[test]
    fn duplicate_id_warn_fires_once_and_never_for_a_local_shadow() {
        // BOTH polarities of `unshadowed_registry`'s dedupe warn, pinned
        // because each failed silently once: deleting the warn survived the
        // whole workspace suite, and an earlier version seeded its `seen` set
        // with the LOCAL store's ids, so the ordinary local-shadows-registry
        // path — the designed precedence mechanism — logged "registry
        // document repeats a profile id" for a document that repeats nothing.
        let reg = |id: &str, name: &str| crate::profile::registry::RegistryProfile {
            id: id.into(),
            name: name.into(),
            engine_version: None,
            keys: BTreeMap::new(),
            detect: None,
        };
        let mut store = ProfileStore::default();
        let _ = store.profiles.insert(
            "shadowed".into(),
            GameProfile {
                name: "Local".into(),
                engine_version: None,
                keys: BTreeMap::new(),
                detect: None,
                mappings: None,
                pak_paths: Vec::new(),
            },
        );
        // `shadowed` appears TWICE — only a repeat reaches the warn branch,
        // so the `contains_key` guard there is unobservable with a single
        // occurrence (removing it survived a probe until this second copy
        // existed). The repeated id appears THREE times, and the count
        // assertion below pins ONE warn line, not two — the once-per-distinct-
        // id flooding cap, which `logs_contain` alone cannot express.
        //
        // The repeated id CARRIES A RAW ESC, making this the escaping pin for
        // this warn: the id is registry-authored text on a terminal sink.
        let esc = '\u{1b}';
        let dup_id = format!("dup{esc}[2JX");
        let cache = RegistryCache {
            fetched_at_unix: 0,
            doc: crate::profile::registry::RegistryDoc {
                profiles: vec![
                    reg("shadowed", "Reg Copy"),
                    reg(&dup_id, "First"),
                    reg(&dup_id, "Second"),
                    reg("shadowed", "Reg Copy Again"),
                    reg(&dup_id, "Third"),
                ],
            },
        };

        let kept: Vec<&str> = unshadowed_registry(&store, &cache)
            .map(|p| p.id.as_str())
            .collect();
        assert_eq!(
            kept,
            vec![dup_id.as_str()],
            "shadow dropped silently, repeat kept once"
        );
        assert!(
            logs_contain("repeats a profile id"),
            "a genuine intra-document repeat must warn"
        );
        assert!(
            logs_contain("\\u{1b}"),
            "the registry-authored id must reach the record ESCAPED"
        );
        assert!(
            !logs_contain(&esc.to_string()),
            "no raw ESC may reach the log record — the `%` sigil would"
        );
        logs_assert(|lines: &[&str]| {
            let n = lines
                .iter()
                .filter(|l| l.contains("repeats a profile id"))
                .count();
            if n == 1 {
                Ok(())
            } else {
                Err(format!("expected exactly ONE dedupe warn line, got {n}"))
            }
        });
        assert!(
            !logs_contain("shadowed"),
            "a locally-shadowed id must NOT be named by the warn, even when \
             the document also repeats it — the local profile wins, nothing \
             registry-side is kept, and the warn's own sentence would be false"
        );
    }

    /// A raw control byte in an untrusted value must not reach the `--detect`
    /// warn raw. That fault interpolates the caller-supplied directory, so an
    /// empty store plus no cache drives `DetectionNoMatch` through the warn
    /// without touching the filesystem.
    ///
    /// Scope, because the wider reading is false: this pins the `--detect` warn
    /// ONLY. The ESC enters through `dir`, which no other warn in this file
    /// sees, so reverting one of those to `%` emits no ESC and both assertions
    /// still pass. The `detection` module's equivalent test does not reach here
    /// either — its call graph never enters `resolve.rs`.
    #[tracing_test::traced_test]
    #[test]
    fn detect_warn_escapes_an_untrusted_dir() {
        let esc = '\u{1b}';
        let dir = std::path::PathBuf::from(format!("{esc}[2JPWNED"));
        let out = detect_profile_inputs_in(&ProfileStore::default(), None, &dir);
        assert!(
            out.mappings.is_none() && out.engine_version.is_none(),
            "an empty store must yield no parse inputs, i.e. the warn arm ran"
        );
        assert!(logs_contain("\\u{1b}"), "ESC must appear escaped");
        assert!(
            !logs_contain(&esc.to_string()),
            "no raw ESC may reach the log record"
        );
    }

    /// Store with one `hero` profile carrying detect rules for
    /// `Game/Paks` and a mappings source.
    fn hero_store_with_detect(mappings: Option<crate::profile::MappingsSource>) -> ProfileStore {
        let mut store = ProfileStore::default();
        let _ = store.profiles.insert(
            "hero".into(),
            GameProfile {
                name: "Hero".into(),
                engine_version: None,
                keys: BTreeMap::new(),
                detect: Some(DetectRules {
                    require_paths: vec!["Game/Paks".into()],
                    ..Default::default()
                }),
                mappings,
                pak_paths: Vec::new(),
            },
        );
        store
    }

    #[test]
    fn named_profile_inputs_in_local_hit_returns_source() {
        // Kills the `-> Ok(None)` mutant and pins the #651 contract: an
        // explicit key must not drop the --game profile's mappings.
        let store = hero_store_with_detect(Some(crate::profile::MappingsSource::Path(
            "/maps/hero.usmap".into(),
        )));
        assert_eq!(
            named_profile_inputs_in(&store, None, "hero")
                .unwrap()
                .mappings,
            Some(crate::profile::MappingsSource::Path(
                "/maps/hero.usmap".into()
            ))
        );
    }

    #[test]
    fn named_profile_inputs_in_unknown_id_is_profile_not_found() {
        // A typo'd --game must be LOUD even with --aes-key set — never a
        // silent run stripped of its parse inputs (R1 architect
        // finding).
        let store = hero_store_with_detect(None);
        let err = named_profile_inputs_in(&store, None, "absent");
        assert!(matches!(
            err,
            Err(PaksmithError::Profile {
                fault: ProfileFault::ProfileNotFound { ref id }
            }) if id == "absent"
        ));
    }

    #[test]
    fn named_profile_inputs_in_cached_registry_id_is_none() {
        use crate::profile::registry::{RegistryDoc, RegistryProfile};
        // A cached registry id is a VALID selection; registry profiles
        // cannot carry mappings, so the answer is None — not an error.
        let store = ProfileStore::default();
        let cache = RegistryCache {
            fetched_at_unix: 0,
            doc: RegistryDoc {
                profiles: vec![RegistryProfile {
                    id: "reg".into(),
                    name: "Reg".into(),
                    engine_version: None,
                    keys: BTreeMap::new(),
                    detect: None,
                }],
            },
        };
        assert_eq!(
            named_profile_inputs_in(&store, Some(&cache), "reg")
                .unwrap()
                .mappings,
            None
        );
    }

    /// A registry cache fetched at `FETCHED_AT` holding only `hero`.
    fn hero_cache() -> RegistryCache {
        RegistryCache {
            fetched_at_unix: FETCHED_AT,
            doc: crate::profile::registry::RegistryDoc {
                profiles: vec![crate::profile::registry::RegistryProfile {
                    id: "hero".into(),
                    name: "Hero".into(),
                    engine_version: None,
                    keys: BTreeMap::new(),
                    detect: None,
                }],
            },
        }
    }

    const FETCHED_AT: u64 = 1_000_000;
    const STALENESS_HOURS: u64 = 1;

    #[test]
    fn a_fresh_cache_holding_the_id_needs_no_fetch() {
        let cache = hero_cache();
        assert!(!needs_fetch(
            Some(&cache),
            "hero",
            FETCHED_AT,
            STALENESS_HOURS
        ));
    }

    #[test]
    fn a_stale_cache_needs_a_fetch_even_holding_the_id() {
        let cache = hero_cache();
        let later = FETCHED_AT + 3601;
        assert!(needs_fetch(Some(&cache), "hero", later, STALENESS_HOURS));
    }

    #[test]
    fn a_fresh_cache_lacking_the_id_needs_a_fetch() {
        let cache = hero_cache();
        assert!(needs_fetch(
            Some(&cache),
            "villain",
            FETCHED_AT,
            STALENESS_HOURS
        ));
    }

    #[test]
    fn no_cache_needs_a_fetch() {
        assert!(needs_fetch(None, "hero", FETCHED_AT, STALENESS_HOURS));
    }

    #[test]
    fn engine_version_parses_from_a_local_profile() {
        let mut store = hero_store_with_detect(None);
        assert_eq!(
            named_profile_inputs_in(&store, None, "hero")
                .unwrap()
                .engine_version,
            None,
            "no stored version means no hint"
        );
        store
            .profiles
            .get_mut("hero")
            .expect("seeded")
            .engine_version = Some("5.3".into());
        assert_eq!(
            named_profile_inputs_in(&store, None, "hero")
                .unwrap()
                .engine_version,
            crate::asset::UeVersion::parse_lenient("5.3")
        );
    }

    #[test]
    fn detect_matching_a_registry_profile_still_yields_its_engine_version() {
        // The registry ships detect rules so auto-detection works out
        // of the box, and registry profiles carry engine_version — so
        // a registry-sourced --detect match must NOT lose the hint.
        // (Local-store-only lookup was invisible pre-#656 because
        // registry profiles never carried mappings.)
        let game = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(game.path().join("Game/Paks")).unwrap();
        let store = ProfileStore::default(); // registry-only id
        let cache = RegistryCache {
            fetched_at_unix: 0,
            doc: crate::profile::registry::RegistryDoc {
                profiles: vec![crate::profile::registry::RegistryProfile {
                    id: "reg".into(),
                    name: "Registry".into(),
                    engine_version: Some("5.3".into()),
                    keys: BTreeMap::new(),
                    detect: Some(DetectRules {
                        require_paths: vec!["Game/Paks".into()],
                        ..Default::default()
                    }),
                }],
            },
        };
        let inputs = detect_profile_inputs_in(&store, Some(&cache), game.path());
        assert_eq!(
            inputs.engine_version,
            crate::asset::UeVersion::parse_lenient("5.3"),
            "a registry-sourced detect match must carry its engine version"
        );
        assert_eq!(inputs.mappings, None, "registry still carries no mappings");
    }

    #[test]
    fn engine_version_crosses_the_registry_split_unlike_mappings() {
        // The #656 asymmetry: RegistryProfile has always carried
        // engine_version, so a registry-sourced selection supplies a
        // parse hint even though it can never supply mappings.
        let store = ProfileStore::default();
        let cache = RegistryCache {
            fetched_at_unix: 0,
            doc: crate::profile::registry::RegistryDoc {
                profiles: vec![crate::profile::registry::RegistryProfile {
                    id: "reg".into(),
                    name: "Registry".into(),
                    engine_version: Some("5.3".into()),
                    keys: BTreeMap::new(),
                    detect: None,
                }],
            },
        };
        let inputs = named_profile_inputs_in(&store, Some(&cache), "reg").unwrap();
        assert_eq!(inputs.mappings, None, "registry never carries mappings");
        assert_eq!(
            inputs.engine_version,
            crate::asset::UeVersion::parse_lenient("5.3"),
            "registry DOES carry the engine version"
        );
    }

    #[tracing_test::traced_test]
    #[test]
    fn unparsable_engine_version_degrades_to_no_hint() {
        // Hand-edited or registry-authored garbage must never fail an
        // open — it degrades to "no hint", i.e. the pre-#656 parse.
        //
        // The value also carries a raw ESC, which makes this the pin for
        // `parse_engine_version`'s warn: `value` is a plain `&str` field and
        // records via `record_str`, which escapes. The `%` sigil would not.
        let esc = '\u{1b}';
        let mut store = hero_store_with_detect(None);
        store
            .profiles
            .get_mut("hero")
            .expect("seeded")
            .engine_version = Some(format!("{esc}[2JFortnite Chapter 5"));
        assert_eq!(
            named_profile_inputs_in(&store, None, "hero")
                .expect("a malformed version is not an error")
                .engine_version,
            None
        );
        assert!(logs_contain("\\u{1b}"), "ESC must appear escaped");
        assert!(
            !logs_contain(&esc.to_string()),
            "no raw ESC may reach the log record"
        );
    }

    #[test]
    fn detect_profile_inputs_in_unique_match() {
        let game_dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(game_dir.path().join("Game/Paks")).unwrap();
        let store = hero_store_with_detect(Some(crate::profile::MappingsSource::Path(
            "/maps/hero.usmap".into(),
        )));
        assert_eq!(
            detect_profile_inputs_in(&store, None, game_dir.path()).mappings,
            Some(crate::profile::MappingsSource::Path(
                "/maps/hero.usmap".into()
            )),
            "a UNIQUE --detect match supplies the profile's mappings"
        );
    }

    #[test]
    fn detect_profile_inputs_in_no_match_is_none() {
        let empty_dir = tempfile::tempdir().unwrap();
        let store = hero_store_with_detect(Some(crate::profile::MappingsSource::Path(
            "/maps/hero.usmap".into(),
        )));
        assert_eq!(
            detect_profile_inputs_in(&store, None, empty_dir.path()).mappings,
            None,
            "zero detect matches degrade to None"
        );
    }

    #[test]
    fn detect_profile_inputs_in_ambiguous_is_none() {
        let game_dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(game_dir.path().join("Game/Paks")).unwrap();
        let mut store = hero_store_with_detect(Some(crate::profile::MappingsSource::Path(
            "/maps/hero.usmap".into(),
        )));
        // Second profile matching the same directory → ambiguous.
        let hero = store.profiles["hero"].clone();
        let _ = store.profiles.insert("hero2".into(), hero);
        assert_eq!(
            detect_profile_inputs_in(&store, None, game_dir.path()).mappings,
            None,
            "ambiguous detection degrades to None"
        );
    }

    fn detect_match(id: &str) -> DetectMatch {
        DetectMatch {
            id: id.into(),
            name: id.into(),
            source: "local",
        }
    }

    #[test]
    fn ambiguous_ids_lists_the_cap_then_counts_the_rest() {
        let ids = |n: usize| -> Vec<DetectMatch> {
            (0..n).map(|i| detect_match(&format!("m{i}"))).collect()
        };
        assert_eq!(ambiguous_ids(&ids(8)), "m0, m1, m2, m3, m4, m5, m6, m7");
        assert_eq!(
            ambiguous_ids(&ids(9)),
            "m0, m1, m2, m3, m4, m5, m6, m7, … and 1 more"
        );
        assert!(ambiguous_ids(&ids(10_000)).ends_with(", m7, … and 9992 more"));
    }

    #[test]
    fn ambiguous_ids_clamps_each_listed_id() {
        use crate::untrusted::test_support::hostile_name;

        let matches: Vec<DetectMatch> =
            (0..20).map(|_| detect_match(&hostile_name("ID"))).collect();
        let listed = ambiguous_ids(&matches);

        assert_eq!(listed.matches("IDKEPT").count(), MAX_AMBIGUOUS_IDS_LISTED);
        assert!(!listed.contains("IDCUT"), "{listed:?}");
    }

    #[test]
    fn unique_detect_id_arms() {
        let dir = Path::new("/tmp/g");
        assert_eq!(
            unique_detect_id(vec![detect_match("only")], dir).unwrap(),
            "only"
        );
        assert!(matches!(
            unique_detect_id(vec![], dir),
            Err(PaksmithError::Profile {
                fault: ProfileFault::DetectionNoMatch { .. }
            })
        ));
        let err = unique_detect_id(vec![detect_match("a"), detect_match("b")], dir);
        assert!(matches!(
            err,
            Err(PaksmithError::Profile {
                fault: ProfileFault::DetectionAmbiguous { ref ids, .. }
            }) if ids == "a, b"
        ));
        // Past the cap, the error carries the bounded list.
        let many = (0..9).map(|i| detect_match(&format!("m{i}"))).collect();
        let Err(PaksmithError::Profile {
            fault: ProfileFault::DetectionAmbiguous { ids, .. },
        }) = unique_detect_id(many, dir)
        else {
            panic!("expected DetectionAmbiguous");
        };
        assert_eq!(ids, "m0, m1, m2, m3, m4, m5, m6, m7, … and 1 more");
    }

    #[test]
    fn profile_inputs_in_returns_local_source() {
        let mut store = ProfileStore::default();
        let _ = store.profiles.insert(
            "hero".into(),
            GameProfile {
                name: "Hero".into(),
                engine_version: None,
                keys: BTreeMap::new(),
                detect: None,
                mappings: Some(crate::profile::MappingsSource::Path(
                    "/maps/hero.usmap".into(),
                )),
                pak_paths: Vec::new(),
            },
        );
        assert_eq!(
            profile_inputs_in(&store, None, "hero").mappings,
            Some(crate::profile::MappingsSource::Path(
                "/maps/hero.usmap".into()
            ))
        );
        assert_eq!(
            profile_inputs_in(&store, None, "absent").mappings,
            None,
            "unknown id is None, not an error"
        );
    }

    #[test]
    fn profile_inputs_in_none_when_profile_has_no_mappings() {
        let mut store = ProfileStore::default();
        let _ = store.profiles.insert(
            "plain".into(),
            GameProfile {
                name: "Plain".into(),
                engine_version: None,
                keys: BTreeMap::new(),
                detect: None,
                mappings: None,
                pak_paths: Vec::new(),
            },
        );
        assert_eq!(profile_inputs_in(&store, None, "plain").mappings, None);
    }

    /// Store with one `hero` profile carrying pak_paths patterns —
    /// delegates to `hero_store_with_detect` so the detect rules the
    /// --detect legs depend on live in exactly one place.
    fn hero_store_with_pak_paths(patterns: Vec<String>) -> ProfileStore {
        let mut store = hero_store_with_detect(None);
        store
            .profiles
            .get_mut("hero")
            .expect("hero_store_with_detect inserts it")
            .pak_paths = patterns;
        store
    }

    #[test]
    fn profile_pak_patterns_in_game_hit_returns_patterns_verbatim() {
        let store = hero_store_with_pak_paths(vec!["/g/Paks/*.pak".into(), "Extra/*.pak".into()]);
        let got = profile_pak_patterns_in(&store, None, Some("hero"), None).unwrap();
        assert_eq!(got.id, "hero");
        assert_eq!(
            got.patterns,
            vec!["/g/Paks/*.pak".to_string(), "Extra/*.pak".to_string()],
            "patterns pass through verbatim, order preserved"
        );
    }

    #[test]
    fn profile_pak_patterns_in_empty_patterns_is_no_pak_paths_fault() {
        // A profile that exists but records no archive locations is a
        // TYPED fault, not an empty success — the remedy (add patterns)
        // is the same whether the profile is local-without-field or
        // registry-sourced, so both collapse to NoPakPaths.
        let store = hero_store_with_pak_paths(Vec::new());
        let err = profile_pak_patterns_in(&store, None, Some("hero"), None).unwrap_err();
        assert!(
            matches!(
                &err,
                PaksmithError::Profile {
                    fault: ProfileFault::NoPakPaths { id }
                } if id == "hero"
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn profile_pak_patterns_in_registry_only_id_is_no_pak_paths_fault() {
        // RegistryProfile has no pak_paths field (deny_unknown_fields +
        // ed25519-signed doc — see MappingsSource's registry note), so a
        // cached registry id is a VALID selection that still faults.
        let store = ProfileStore::default();
        let cache = RegistryCache {
            fetched_at_unix: 0,
            doc: crate::profile::registry::RegistryDoc {
                profiles: vec![crate::profile::registry::RegistryProfile {
                    id: "reg-game".into(),
                    name: "Registry Game".into(),
                    engine_version: None,
                    keys: BTreeMap::new(),
                    detect: None,
                }],
            },
        };
        let err =
            profile_pak_patterns_in(&store, Some(&cache), Some("reg-game"), None).unwrap_err();
        assert!(
            matches!(
                &err,
                PaksmithError::Profile {
                    fault: ProfileFault::NoPakPaths { id }
                } if id == "reg-game"
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn profile_pak_patterns_in_unknown_id_is_profile_not_found() {
        let store = hero_store_with_pak_paths(vec!["/g/*.pak".into()]);
        let err = profile_pak_patterns_in(&store, None, Some("absent"), None).unwrap_err();
        assert!(
            matches!(
                &err,
                PaksmithError::Profile {
                    fault: ProfileFault::ProfileNotFound { id }
                } if id == "absent"
            ),
            "a typo'd --game must be LOUD, got {err:?}"
        );
    }

    #[test]
    fn profile_pak_patterns_in_detect_unique_match_returns_patterns() {
        let game = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(game.path().join("Game/Paks")).unwrap();
        let store = hero_store_with_pak_paths(vec!["Game/Paks/*.pak".into()]);
        let got = profile_pak_patterns_in(&store, None, None, Some(game.path())).unwrap();
        assert_eq!(got.id, "hero");
        assert_eq!(got.patterns, vec!["Game/Paks/*.pak".to_string()]);
    }

    #[test]
    fn profile_pak_patterns_in_detect_nonexistent_dir_is_invalid_argument() {
        let store = hero_store_with_pak_paths(vec!["/g/*.pak".into()]);
        let err =
            profile_pak_patterns_in(&store, None, None, Some(Path::new("/definitely/not/a/dir")))
                .unwrap_err();
        assert!(
            matches!(
                &err,
                PaksmithError::InvalidArgument {
                    arg: "--detect",
                    ..
                }
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn profile_pak_patterns_in_game_wins_over_detect() {
        // Mirror of resolve_pak_context's precedence: --game overrides
        // --detect entirely (the dir is never even validated).
        let store = hero_store_with_pak_paths(vec!["/g/*.pak".into()]);
        let got = profile_pak_patterns_in(
            &store,
            None,
            Some("hero"),
            Some(Path::new("/definitely/not/a/dir")),
        )
        .unwrap();
        assert_eq!(got.id, "hero");
    }

    #[test]
    fn profile_pak_patterns_in_neither_selector_is_invalid_argument() {
        let store = hero_store_with_pak_paths(vec!["/g/*.pak".into()]);
        let err = profile_pak_patterns_in(&store, None, None, None).unwrap_err();
        assert!(
            matches!(&err, PaksmithError::InvalidArgument { .. }),
            "got {err:?}"
        );
    }

    #[test]
    fn detect_in_local_marker_matches() {
        let game = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(game.path().join("Game/Paks")).unwrap();
        let mut store = ProfileStore::default();
        let _ = store.profiles.insert(
            "demo".into(),
            GameProfile {
                name: "Demo".into(),
                engine_version: None,
                keys: BTreeMap::new(),
                detect: Some(DetectRules {
                    require_paths: vec!["Game/Paks".into()],
                    ..Default::default()
                }),
                mappings: None,
                pak_paths: Vec::new(),
            },
        );
        let got = detect_in(&store, None, game.path());
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].id, "demo");
        assert_eq!(got[0].source, "local");
    }

    #[test]
    fn detect_in_local_shadows_registry_same_id() {
        let game = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(game.path().join("Game/Paks")).unwrap();
        let rules = DetectRules {
            require_paths: vec!["Game/Paks".into()],
            ..Default::default()
        };
        let mut store = ProfileStore::default();
        let _ = store.profiles.insert(
            "demo".into(),
            GameProfile {
                name: "Local".into(),
                engine_version: None,
                keys: BTreeMap::new(),
                detect: Some(rules.clone()),
                mappings: None,
                pak_paths: Vec::new(),
            },
        );
        let cache = RegistryCache {
            fetched_at_unix: 0,
            doc: crate::profile::registry::RegistryDoc {
                profiles: vec![crate::profile::registry::RegistryProfile {
                    id: "demo".into(),
                    name: "Registry".into(),
                    engine_version: None,
                    keys: BTreeMap::new(),
                    detect: Some(rules),
                }],
            },
        };
        let got = detect_in(&store, Some(&cache), game.path());
        // "demo" appears ONCE (local shadows the registry entry of the same id).
        assert_eq!(got.iter().filter(|m| m.id == "demo").count(), 1);
        assert_eq!(got[0].source, "local");
    }

    #[test]
    fn detect_in_registry_only_matches() {
        let game = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(game.path().join("Game/Paks")).unwrap();
        let rules = DetectRules {
            require_paths: vec!["Game/Paks".into()],
            ..Default::default()
        };
        let store = ProfileStore::default(); // empty — no local profiles
        let cache = RegistryCache {
            fetched_at_unix: 0,
            doc: crate::profile::registry::RegistryDoc {
                profiles: vec![crate::profile::registry::RegistryProfile {
                    id: "reg-game".into(),
                    name: "Registry Game".into(),
                    engine_version: None,
                    keys: BTreeMap::new(),
                    detect: Some(rules),
                }],
            },
        };
        let got = detect_in(&store, Some(&cache), game.path());
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].id, "reg-game");
        assert_eq!(got[0].source, "registry");
    }

    #[test]
    fn available_in_lists_local_then_unshadowed_registry() {
        let mut store = ProfileStore::default();
        let _ = store.profiles.insert(
            "local1".into(),
            GameProfile {
                name: "L1".into(),
                engine_version: None,
                keys: BTreeMap::new(),
                detect: None,
                mappings: None,
                pak_paths: Vec::new(),
            },
        );
        let _ = store.profiles.insert(
            "shared".into(),
            GameProfile {
                name: "Local".into(),
                engine_version: None,
                keys: BTreeMap::new(),
                detect: None,
                mappings: None,
                pak_paths: Vec::new(),
            },
        );
        let cache = RegistryCache {
            fetched_at_unix: 0,
            doc: crate::profile::registry::RegistryDoc {
                profiles: vec![
                    crate::profile::registry::RegistryProfile {
                        id: "shared".into(),
                        name: "Reg".into(),
                        engine_version: None,
                        keys: BTreeMap::new(),
                        detect: None,
                    },
                    crate::profile::registry::RegistryProfile {
                        id: "reg1".into(),
                        name: "R1".into(),
                        engine_version: None,
                        keys: BTreeMap::new(),
                        detect: None,
                    },
                    // A registry document may repeat an id — `validate_caps`
                    // bounds count and string lengths, never uniqueness. This
                    // half of the dedupe reaches the GUI's profile list, and
                    // reverting `available_in` to a local-shadowing-only loop
                    // used to survive the entire workspace suite.
                    crate::profile::registry::RegistryProfile {
                        id: "reg1".into(),
                        name: "R1 Duplicate".into(),
                        engine_version: None,
                        keys: BTreeMap::new(),
                        detect: None,
                    },
                ],
            },
        };
        let got = available_in(&store, Some(&cache));
        let ids: Vec<_> = got.iter().map(|m| m.id.as_str()).collect();
        // Both local1 and reg1 appear.
        assert!(ids.contains(&"local1"), "local1 must appear");
        assert!(ids.contains(&"reg1"), "reg1 must appear");
        // "shared" appears exactly once (local shadows the registry entry).
        assert_eq!(
            got.iter().filter(|m| m.id == "shared").count(),
            1,
            "shared must appear exactly once"
        );
        // The shared entry that appears has local source.
        let shared = got.iter().find(|m| m.id == "shared").unwrap();
        assert_eq!(shared.source, "local");
        // A repeated REGISTRY id collapses to its first occurrence, matching
        // `RegistryCache::get`'s `.find()` so every layered view names the same
        // profile.
        assert_eq!(
            got.iter().filter(|m| m.id == "reg1").count(),
            1,
            "a repeated registry id must appear exactly once"
        );
        assert_eq!(
            got.iter().find(|m| m.id == "reg1").unwrap().name,
            "R1",
            "first occurrence wins, as `RegistryCache::get` does"
        );
        // The `registry` token on THIS surface. `ResolvedProfile::source()`'s
        // doc claims the per-surface pins are what catch a partial rename;
        // without this one that claim was false for the GUI's path, which is
        // the only consumer of `available_in`.
        assert_eq!(
            got.iter().find(|m| m.id == "reg1").unwrap().source,
            "registry",
            "registry-only rows carry the exact wire token"
        );
        // Local rows precede registry-only rows — the emission order the doc
        // promises and the GUI's selector renders.
        let first_registry = got.iter().position(|m| m.source == "registry").unwrap();
        let last_local = got.iter().rposition(|m| m.source == "local").unwrap();
        assert!(
            last_local < first_registry,
            "all local rows must precede registry-only rows: {:?}",
            got.iter().map(|m| (&m.id, m.source)).collect::<Vec<_>>()
        );
        // Local profiles appear before registry-only ones.
        let local1_pos = ids.iter().position(|&id| id == "local1").unwrap();
        let reg1_pos = ids.iter().position(|&id| id == "reg1").unwrap();
        assert!(
            local1_pos < reg1_pos,
            "local profiles must precede registry-only profiles"
        );
    }

    #[tokio::test]
    async fn aes_key_short_circuits_resolution() {
        // A bogus path that doesn't exist — proves we never read it when --aes-key wins.
        let hex = "ab".repeat(32);
        let key = crate::AesKey::from_hex(&hex).unwrap();
        let got = resolve_pak_key(Path::new("/nonexistent/x.pak"), Some(&key), None, None)
            .await
            .unwrap();
        // AesKey doesn't implement PartialEq (security); compare via to_hex().
        assert_eq!(got.unwrap().to_hex(), hex);
    }

    #[tokio::test]
    async fn resolve_emits_a_profile_resolve_span() {
        // #665: key resolution is an operation boundary (it can do store I/O
        // and a registry fetch). This drives the zero-I/O early return, which
        // still enters the instrumented function — no config-dir exposure.
        let rec = crate::test_spans::SpanRecorder::capture_until_async(
            || async {
                let _ = resolve_pak_key(Path::new("/nonexistent/x.pak"), None, None, None)
                    .await
                    .expect("no-flags resolution");
            },
            |r| r.count("profile_resolve") == 1,
        )
        .await;
        assert_eq!(
            rec.count("profile_resolve"),
            1,
            "key resolution must emit exactly one profile_resolve span; got {:?}",
            rec.names()
        );
        assert!(
            rec.field("profile_resolve", "path")
                .is_some_and(|p| p.contains("x.pak")),
            "profile_resolve carries the pak path"
        );
    }

    /// A set's resolution is the same operation boundary as one archive's,
    /// and names no archive. The no-selector arm touches no store.
    #[tokio::test]
    async fn resolve_set_context_emits_a_profile_resolve_span_without_a_path() {
        let rec = crate::test_spans::SpanRecorder::capture_until_async(
            || async {
                let _ = resolve_set_context(None, None, None)
                    .await
                    .expect("no-selector resolution");
            },
            |r| r.count("profile_resolve") == 1,
        )
        .await;
        assert_eq!(
            rec.count("profile_resolve"),
            1,
            "set resolution must emit exactly one profile_resolve span; got {:?}",
            rec.names()
        );
        assert_eq!(rec.field("profile_resolve", "path"), None);
    }

    #[tokio::test]
    async fn no_flags_returns_none() {
        let got = resolve_pak_key(Path::new("/nonexistent/x.pak"), None, None, None)
            .await
            .unwrap();
        assert!(got.is_none());
    }

    // ── Kill 1: resolve_within -> Ok(None) mutant ─────────────────────────────
    //
    // A populated BTreeMap with KeyGuid::ZERO must yield Ok(Some(key)).
    // The `-> Ok(None)` mutant would return None despite a matching key being
    // present — the to_hex assertion below catches that.
    // An EMPTY map is Ok(None) (mappings-only profile, #651); a populated
    // map with no matching GUID is Err (NoKeyForGuid) — the pair kills the
    // `is_empty() -> true` / `-> false` mutants in both directions.

    #[test]
    fn resolve_within_zero_key_found() {
        let hex = "ab".repeat(32);
        let key = crate::AesKey::from_hex(&hex).unwrap();
        let mut map = BTreeMap::new();
        let _ = map.insert(KeyGuid::ZERO, key);
        let got = resolve_within(&map, "demo", None).unwrap();
        assert_eq!(
            got.unwrap().to_hex(),
            hex,
            "populated map must return Ok(Some(key))"
        );
    }

    #[test]
    fn resolve_within_empty_map_is_none_not_error() {
        // #651: a profile with NO keys at all (mappings-only) resolves to
        // "no key" — an unencrypted pak proceeds; an encrypted one fails
        // loudly at open. Pre-#651 this was Err(NoKeyForGuid).
        let map: BTreeMap<KeyGuid, crate::AesKey> = BTreeMap::new();
        let got = resolve_within(&map, "demo", None).unwrap();
        assert!(got.is_none(), "empty map must be Ok(None)");
    }

    #[test]
    fn resolve_within_populated_map_without_match_errors() {
        // A POPULATED map with no entry for the pak's GUID (and no
        // zero-default) is a genuine mismatch → NoKeyForGuid.
        let hex = "ab".repeat(32);
        let key = crate::AesKey::from_hex(&hex).unwrap();
        let mut map = BTreeMap::new();
        let _ = map.insert(KeyGuid::from_bytes([0xA1; 16]), key);
        let err = resolve_within(&map, "demo", Some([0xB2; 16]));
        assert!(
            err.is_err(),
            "populated map without a match must stay Err(NoKeyForGuid)"
        );
    }

    /// `--game` wins without looking at the `--detect` directory.
    #[test]
    fn selected_id_prefers_game_over_detect() {
        let got = selected_id(Some("hero"), Some(Path::new("/nonexistent/install"))).unwrap();
        assert_eq!(got.as_deref(), Some("hero"));
    }

    #[test]
    fn selected_id_without_a_selector_is_none() {
        assert_eq!(selected_id(None, None).unwrap(), None);
    }

    #[test]
    fn selected_id_refuses_a_detect_path_that_is_not_a_directory() {
        let err = selected_id(None, Some(Path::new("/nonexistent/install"))).unwrap_err();
        assert!(
            matches!(
                err,
                PaksmithError::InvalidArgument {
                    arg: "--detect",
                    ..
                }
            ),
            "{err}"
        );
    }

    #[test]
    fn selected_profile_in_carries_the_profiles_keys() {
        let mut store = hero_store_with_detect(None);
        let hex = "ab".repeat(32);
        let _ = store.profiles.get_mut("hero").unwrap().keys.insert(
            KeyGuid::from_bytes([0x11; 16]),
            crate::AesKey::from_hex(&hex).unwrap(),
        );
        let got = selected_profile_in(&store, None, "hero").unwrap();
        let keys: Vec<_> = got.keys.iter().map(|(g, k)| (*g, k.to_hex())).collect();
        assert_eq!(keys, [(KeyGuid::from_bytes([0x11; 16]), hex)]);
    }

    /// A set context over the profile `hero` holding `keys`, each a key GUID
    /// and the byte its key repeats.
    fn profile_set(keys: &[([u8; 16], u8)]) -> SetOpenContext {
        let keys = keys
            .iter()
            .map(|&(guid, byte)| (KeyGuid::from_bytes(guid), AesKey::new([byte; 32])))
            .collect();
        ProfileParseSources::default().into_set_context(SetKeys::Profile {
            id: "hero".into(),
            keys,
        })
    }

    fn explicit_set(byte: u8) -> SetOpenContext {
        ProfileParseSources::default().into_set_context(SetKeys::Explicit(AesKey::new([byte; 32])))
    }

    /// The hex of the key `ctx` answers for `guid`.
    fn set_key_hex(ctx: &SetOpenContext, guid: Option<[u8; 16]>) -> Option<String> {
        ctx.key_for(guid).unwrap().map(|k| k.to_hex())
    }

    #[test]
    fn set_key_for_an_explicit_key_ignores_the_guid() {
        let ctx = explicit_set(0xab);
        for guid in [None, Some([0; 16]), Some([0x11; 16])] {
            assert_eq!(set_key_hex(&ctx, guid), Some("ab".repeat(32)), "{guid:?}");
        }
    }

    #[test]
    fn set_key_for_no_selector_or_no_profile_keys_is_none() {
        let unkeyed = ProfileParseSources::default().into_set_context(SetKeys::Unkeyed);
        assert_eq!(set_key_hex(&unkeyed, Some([0x11; 16])), None);
        assert_eq!(set_key_hex(&profile_set(&[]), Some([0x11; 16])), None);
    }

    #[test]
    fn set_key_for_takes_the_exact_guid_then_the_zero_guid() {
        let ctx = profile_set(&[([0; 16], 0xaa), ([0x11; 16], 0xbb)]);
        assert_eq!(set_key_hex(&ctx, Some([0x11; 16])), Some("bb".repeat(32)));
        assert_eq!(set_key_hex(&ctx, Some([0x22; 16])), Some("aa".repeat(32)));
        assert_eq!(set_key_hex(&ctx, None), Some("aa".repeat(32)));
    }

    #[test]
    fn set_key_for_a_guid_the_profile_has_no_key_for_is_no_key_for_guid() {
        let err = profile_set(&[([0x11; 16], 0xbb)])
            .key_for(Some([0x22; 16]))
            .unwrap_err();
        assert!(
            matches!(
                &err,
                PaksmithError::Profile {
                    fault: ProfileFault::NoKeyForGuid { id, guid }
                } if id == "hero" && *guid == "22".repeat(16)
            ),
            "{err}"
        );
    }

    /// A selected local profile's set context answers with the profile's
    /// keys and carries its mappings and engine version.
    #[test]
    fn set_context_carries_a_local_profiles_keys_and_parse_inputs() {
        let mappings = MappingsSource::Path("/maps/hero.usmap".into());
        let mut store = hero_store_with_detect(Some(mappings.clone()));
        let hero = store.profiles.get_mut("hero").unwrap();
        hero.engine_version = Some("5.3".into());
        let _ = hero
            .keys
            .insert(KeyGuid::from_bytes([0x11; 16]), AesKey::new([0xcd; 32]));
        let ctx = selected_profile_in(&store, None, "hero")
            .unwrap()
            .into_set_context("hero".into());
        assert_eq!(set_key_hex(&ctx, Some([0x11; 16])), Some("cd".repeat(32)));
        assert!(ctx.key_for(Some([0x22; 16])).is_err());
        let version = crate::asset::UeVersion::parse_lenient("5.3");
        assert!(version.is_some());
        assert_eq!(ctx.mappings, Some(mappings));
        assert_eq!(ctx.engine_version, version);
        assert_eq!(ctx.parse_inputs(None).engine_version_hint, version);
    }

    /// `--aes-key` alone reads no store: its key answers for every archive.
    #[tokio::test]
    async fn resolve_set_context_with_only_an_aes_key_uses_it_for_every_guid() {
        let key = AesKey::new([0xab; 32]);
        let ctx = resolve_set_context(Some(&key), None, None).await.unwrap();
        assert_eq!(set_key_hex(&ctx, Some([0x11; 16])), Some("ab".repeat(32)));
        assert_eq!(ctx.mappings, None);
    }

    #[tokio::test]
    async fn resolve_set_context_without_a_selector_has_no_key() {
        let ctx = resolve_set_context(None, None, None).await.unwrap();
        assert_eq!(set_key_hex(&ctx, Some([0x11; 16])), None);
    }

    #[tokio::test]
    async fn resolve_set_context_refuses_a_detect_path_that_is_not_a_directory() {
        let err = resolve_set_context(None, None, Some(Path::new("/nonexistent/install")))
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                PaksmithError::InvalidArgument {
                    arg: "--detect",
                    ..
                }
            ),
            "{err}"
        );
    }

    /// Neither key's hex reaches `Debug`, which still names the profile and
    /// its key GUID.
    #[test]
    fn set_context_debug_shows_no_key_material() {
        let profile = format!("{:?}", profile_set(&[([0x11; 16], 0xcd)]));
        assert!(
            profile.contains("\"hero\"") && profile.contains("17, 17"),
            "{profile}"
        );
        assert!(!profile.contains(&"cd".repeat(32)), "{profile}");
        let explicit = format!("{:?}", explicit_set(0xab));
        assert!(explicit.contains("Explicit"), "{explicit}");
        assert!(!explicit.contains(&"ab".repeat(32)), "{explicit}");
        assert!(!explicit.contains("171, 171"), "{explicit}");
        assert!(!profile.contains("205, 205"), "{profile}");
    }
}
