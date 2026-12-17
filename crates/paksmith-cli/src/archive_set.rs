//! What a command that runs over a set of archives reports about them.

use serde::Serialize;

use paksmith_core::KeyGuid;
use paksmith_core::container::SkipNotice;

/// An archive a run left out, and why.
#[derive(Debug, Serialize)]
pub(crate) struct SkippedRecord {
    pub(crate) archive: String,
    /// [`paksmith_core::container::SkipReason::as_str`]'s token.
    pub(crate) reason: &'static str,
    /// The key GUID its footer records, as 32 hex digits; absent when the
    /// footer couldn't be read or the archive predates pak v7.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) guid: Option<String>,
    pub(crate) error: String,
}

impl From<&SkipNotice> for SkippedRecord {
    fn from(notice: &SkipNotice) -> Self {
        Self {
            archive: notice.source().display().to_string(),
            reason: notice.reason().as_str(),
            guid: notice.guid().map(|g| KeyGuid::from_bytes(g).to_hex()),
            error: notice.error().to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use paksmith_core::container::{OpenOptions, open_archives};

    use super::*;

    /// An encrypted index opened with no key is left out as `no_key` with
    /// its zero GUID.
    #[test]
    fn a_skip_notice_becomes_its_record() {
        let pak = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/real_v8b_encrypted_index.pak");
        let options = OpenOptions::new();
        let opened = open_archives(std::slice::from_ref(&pak), &options, |_, _| Ok(None)).unwrap();
        let record = SkippedRecord::from(&opened.skipped[0]);
        assert_eq!(record.archive, pak.display().to_string());
        assert_eq!(record.reason, "no_key");
        assert_eq!(record.guid, Some("00".repeat(16)));
        assert!(
            record.error.starts_with("decryption failed"),
            "{}",
            record.error
        );
    }
}
