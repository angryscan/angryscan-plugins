//! `globset`-based include/exclude object path filtering.

use ads_plugin_sdk::SdkError;
use globset::{Glob, GlobSet, GlobSetBuilder};

/// Compiled include/exclude glob filter for connector object paths.
#[derive(Debug, Clone)]
pub struct PathGlobFilter {
    include: Option<GlobSet>,
    exclude: Option<GlobSet>,
}

fn build_globset<S: AsRef<str>>(patterns: &[S]) -> Result<Option<GlobSet>, SdkError> {
    if patterns.is_empty() {
        return Ok(None);
    }
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let glob = Glob::new(pattern.as_ref()).map_err(|err| {
            SdkError::invalid_argument(format!(
                "invalid glob pattern '{}': {err}",
                pattern.as_ref()
            ))
        })?;
        builder.add(glob);
    }
    builder
        .build()
        .map(Some)
        .map_err(|err| SdkError::invalid_argument(format!("failed to compile glob set: {err}")))
}

impl PathGlobFilter {
    /// Compiles include and exclude glob patterns.
    ///
    /// When `include_globs` is empty, all paths are allowed unless matched by `exclude_globs`.
    pub fn compile<S: AsRef<str>>(
        include_globs: &[S],
        exclude_globs: &[S],
    ) -> Result<Self, SdkError> {
        let include = build_globset(include_globs)?;
        let exclude = build_globset(exclude_globs)?;
        Ok(Self { include, exclude })
    }

    /// Returns `true` if `path` passes the compiled include/exclude rules.
    #[must_use]
    pub fn is_allowed(&self, path: &str) -> bool {
        if self
            .exclude
            .as_ref()
            .is_some_and(|exclude| exclude.is_match(path))
        {
            return false;
        }
        self.include
            .as_ref()
            .is_none_or(|include| include.is_match(path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_include_allows_everything_except_exclude() {
        let empty: [&str; 0] = [];
        let filter =
            PathGlobFilter::compile(&empty, &["**/*.tmp", "secrets/**"]).expect("compile filter");

        assert!(filter.is_allowed("docs/report.pdf"));
        assert!(!filter.is_allowed("docs/cache.tmp"));
        assert!(!filter.is_allowed("secrets/key.pem"));
    }

    #[test]
    fn include_restricts_and_exclude_takes_precedence() {
        let filter = PathGlobFilter::compile(&["**/*.csv", "**/*.json"], &["**/archive/**"])
            .expect("compile filter");

        assert!(filter.is_allowed("data/users.csv"));
        assert!(filter.is_allowed("data/config.json"));
        assert!(!filter.is_allowed("data/readme.txt"));
        assert!(!filter.is_allowed("data/archive/users.csv"));
    }

    #[test]
    fn invalid_glob_returns_error() {
        let empty: [&str; 0] = [];
        assert!(PathGlobFilter::compile(&["[unclosed"], &empty).is_err());
    }
}
