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

/// Compiles a [`PathGlobFilter`] from base include/exclude patterns extended with optional
/// JSON-encoded `Vec<String>` overrides (`include_globs_json` / `exclude_globs_json`).
pub fn compile_glob_filter(
    base_includes: &[String],
    base_excludes: &[String],
    include_globs_json: Option<&str>,
    exclude_globs_json: Option<&str>,
) -> Result<PathGlobFilter, SdkError> {
    let mut includes = base_includes.to_vec();
    let mut excludes = base_excludes.to_vec();
    if let Some(raw) = include_globs_json {
        let extra: Vec<String> = serde_json::from_str(raw).map_err(|err| {
            SdkError::invalid_argument(format!("invalid include_globs_json: {err}"))
        })?;
        includes.extend(extra);
    }
    if let Some(raw) = exclude_globs_json {
        let extra: Vec<String> = serde_json::from_str(raw).map_err(|err| {
            SdkError::invalid_argument(format!("invalid exclude_globs_json: {err}"))
        })?;
        excludes.extend(extra);
    }
    PathGlobFilter::compile(&includes, &excludes)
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

    #[test]
    fn compile_glob_filter_merges_json_overrides_and_rejects_malformed_json() {
        let base_inc = vec![String::from("docs/**")];
        let base_exc = vec![String::from("**/*.tmp")];
        let filter = compile_glob_filter(
            &base_inc,
            &base_exc,
            Some(r#"["reports/**"]"#),
            Some(r#"["**/secret.txt"]"#),
        )
        .expect("compile merged filter");

        assert!(filter.is_allowed("docs/readme.md"));
        assert!(filter.is_allowed("reports/q4.csv"));
        assert!(!filter.is_allowed("other/file.txt"));
        assert!(!filter.is_allowed("docs/cache.tmp"));
        assert!(!filter.is_allowed("reports/secret.txt"));

        let inc_err = compile_glob_filter(&base_inc, &base_exc, Some("not-json"), None)
            .expect_err("malformed include_globs_json");
        assert!(format!("{inc_err:?}").contains("invalid include_globs_json"));

        let exc_err = compile_glob_filter(&base_inc, &base_exc, None, Some("{bad}"))
            .expect_err("malformed exclude_globs_json");
        assert!(format!("{exc_err:?}").contains("invalid exclude_globs_json"));
    }
}
