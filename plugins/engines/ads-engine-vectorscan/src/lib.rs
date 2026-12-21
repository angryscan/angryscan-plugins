//! Statically linked BSD-3 `VectorCamp/vectorscan` 5.4.14 SIMD multi-pattern engine plugin
//! (`ADS_ABI_V1` v1.3).

mod ffi;

use std::ffi::CString;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use ads_plugin_sdk::{
    EngineMatch, EnginePlugin, EngineProgramInfo, EngineRuleStatus, HostContext, NativePlugin,
    SdkError, SdkResult,
};
use serde::Deserialize;

use crate::ffi::{
    CompileError, HS_ARCH_ERROR, HS_COMPILER_ERROR, HS_FLAG_SOM_LEFTMOST, HS_FLAG_UTF8, HsDatabase,
    HsScratch, ScanError,
};

static NEXT_PROGRAM_ID: AtomicU64 = AtomicU64::new(1);

/// JSON rule descriptor accepted by `compile_rules`.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum RulesPayload {
    Wrapped { rules: Vec<RuleSpec> },
    List(Vec<RuleSpec>),
}

#[derive(Debug, Clone, Deserialize)]
struct RuleSpec {
    pattern: String,
    #[serde(default)]
    utf8: bool,
    #[serde(default)]
    want_som: bool,
}

/// Native `ADS_ABI_V1` v1.3 Vectorscan engine plugin.
#[derive(Debug, Default)]
pub struct VectorscanEnginePlugin;

/// Compiled Vectorscan program for a rule set.
#[derive(Debug)]
pub struct VectorscanProgram {
    program_id: u64,
    // Keep `template_scratch` before `db` so scratch is dropped before the database.
    template_scratch: Option<Mutex<HsScratch>>,
    db: Option<HsDatabase>,
    database_bytes: u64,
    scratch_bytes: u64,
    rule_statuses: Vec<EngineRuleStatus>,
}

/// Per-thread scratch space for [`VectorscanProgram`].
#[derive(Debug)]
pub struct VectorscanScratch {
    program_id: u64,
    raw: Option<HsScratch>,
}

impl NativePlugin for VectorscanEnginePlugin {
    fn init(_host: &HostContext<'_>, cfg_json: &[u8]) -> SdkResult<Self> {
        if !cfg_json.is_empty() {
            let _: serde_json::Value = serde_json::from_slice(cfg_json).map_err(|err| {
                SdkError::invalid_argument(format!("invalid vectorscan plugin config JSON: {err}"))
            })?;
        }
        Ok(Self)
    }
}

impl EnginePlugin for VectorscanEnginePlugin {
    type Program = VectorscanProgram;
    type Scratch = VectorscanScratch;

    fn probe_platform(&self) -> SdkResult<()> {
        match ffi::valid_platform() {
            Ok(()) => Ok(()),
            Err(HS_ARCH_ERROR) => Err(SdkError::unsupported(
                "current CPU does not meet Vectorscan ISA requirements",
            )),
            Err(code) => Err(SdkError::unsupported(format!(
                "hs_valid_platform failed with code {code}"
            ))),
        }
    }

    fn compile_rules(
        &self,
        _host: &HostContext<'_>,
        rules_json: &[u8],
    ) -> SdkResult<Self::Program> {
        self.probe_platform()?;

        let payload: RulesPayload = serde_json::from_slice(rules_json).map_err(|err| {
            SdkError::invalid_argument(format!("invalid engine rules JSON: {err}"))
        })?;
        let rules = match payload {
            RulesPayload::Wrapped { rules } | RulesPayload::List(rules) => rules,
        };

        compile_rule_specs(&rules)
    }

    fn new_scratch(&self, program: &Self::Program) -> SdkResult<Self::Scratch> {
        let Some(db) = program.db.as_ref() else {
            return Ok(VectorscanScratch {
                program_id: program.program_id,
                raw: None,
            });
        };

        if let Some(template) = program.template_scratch.as_ref()
            && let Ok(guard) = template.lock()
        {
            return match guard.clone_scratch() {
                Ok(cloned) => Ok(VectorscanScratch {
                    program_id: program.program_id,
                    raw: Some(cloned),
                }),
                Err(code) => Err(SdkError::internal_panic(format!(
                    "hs_clone_scratch failed with code {code}"
                ))),
            };
        }

        let raw = db.alloc_scratch().map_err(|code| {
            SdkError::internal_panic(format!("hs_alloc_scratch failed with code {code}"))
        })?;
        Ok(VectorscanScratch {
            program_id: program.program_id,
            raw: Some(raw),
        })
    }

    fn program_info(&self, prog: &Self::Program) -> SdkResult<Option<EngineProgramInfo>> {
        Ok(Some(EngineProgramInfo {
            database_bytes: prog.database_bytes,
            scratch_bytes: prog.scratch_bytes,
            rule_statuses: prog.rule_statuses.clone(),
        }))
    }

    fn scan_window(
        &self,
        program: &Self::Program,
        scratch: &mut Self::Scratch,
        data: &[u8],
        out_matches: &mut Vec<EngineMatch>,
    ) -> SdkResult<()> {
        if program.program_id != scratch.program_id {
            return Err(SdkError::invalid_argument(
                "VectorscanScratch does not belong to this VectorscanProgram",
            ));
        }

        let (Some(db), Some(hs_scratch)) = (program.db.as_ref(), scratch.raw.as_mut()) else {
            return Ok(());
        };

        let statuses = &program.rule_statuses;
        db.scan(hs_scratch, data, |rule_id, from, to| {
            let status = statuses
                .get(rule_id as usize)
                .copied()
                .unwrap_or(EngineRuleStatus::EndOnly);
            let start = usize::try_from(from).unwrap_or(0);
            let end = usize::try_from(to).unwrap_or(data.len());
            let mut m = EngineMatch {
                rule_index: rule_id,
                match_flags: 0,
                start,
                end,
            };
            if status == EngineRuleStatus::EndOnly {
                m = m.with_end_only();
            }
            out_matches.push(m);
            true
        })
        .map_err(|err| match err {
            ScanError::InvalidLength => {
                SdkError::invalid_argument("scan window length exceeds u32::MAX")
            }
            ScanError::CallbackPanicked => {
                SdkError::internal_panic("panic inside Vectorscan match callback")
            }
            ScanError::HsCode(code) => {
                SdkError::internal_panic(format!("hs_scan failed with code {code}"))
            }
        })
    }
}

struct PreparedRule {
    c_pattern: Option<CString>,
    utf8: bool,
}

fn flags_for_rule(utf8: bool, status: EngineRuleStatus) -> u32 {
    let mut flags = 0_u32;
    if utf8 {
        flags |= HS_FLAG_UTF8;
    }
    if status == EngineRuleStatus::SomLeftmost {
        flags |= HS_FLAG_SOM_LEFTMOST;
    }
    flags
}

fn compile_subset(
    prepared: &[PreparedRule],
    statuses: &[EngineRuleStatus],
    active: &[usize],
) -> Result<HsDatabase, ffi::CompileError> {
    let mut exprs = Vec::with_capacity(active.len());
    let mut flags = Vec::with_capacity(active.len());
    let mut ids = Vec::with_capacity(active.len());
    for &idx in active {
        let c_pat = prepared[idx]
            .c_pattern
            .as_ref()
            .expect("active rule must have valid CString");
        exprs.push(c_pat);
        flags.push(flags_for_rule(prepared[idx].utf8, statuses[idx]));
        ids.push(u32::try_from(idx).expect("rule index fits in u32"));
    }
    HsDatabase::compile_multi(&exprs, &flags, &ids)
}

fn degrade_rule(status: &mut EngineRuleStatus) -> bool {
    match *status {
        EngineRuleStatus::SomLeftmost => {
            *status = EngineRuleStatus::EndOnly;
            true
        }
        EngineRuleStatus::EndOnly => {
            *status = EngineRuleStatus::Rejected;
            false
        }
        EngineRuleStatus::Rejected => false,
    }
}

fn map_compile_error(err: &CompileError) -> SdkError {
    let detail = err
        .message
        .as_deref()
        .map_or_else(String::new, |msg| format!(": {msg}"));
    if err.code == HS_ARCH_ERROR {
        SdkError::unsupported(format!(
            "Vectorscan architecture error (code {}){detail}",
            err.code
        ))
    } else {
        SdkError::internal_panic(format!(
            "hs_compile_multi failed with code {}{detail}",
            err.code
        ))
    }
}

fn compile_with_isolation<Db, F>(
    statuses: &mut [EngineRuleStatus],
    active: &mut Vec<usize>,
    compile_fn: &mut F,
) -> Result<Option<Db>, CompileError>
where
    F: FnMut(&[EngineRuleStatus], &[usize]) -> Result<Db, CompileError>,
{
    if active.is_empty() {
        return Ok(None);
    }
    match compile_fn(statuses, active) {
        Ok(db) => Ok(Some(db)),
        Err(err) => isolate_after_error(statuses, active, err, compile_fn),
    }
}

/// Isolates failing rules after `compile_fn` returned `err`, reusing the resulting `Db` on
/// success and immediately propagating non-`HS_COMPILER_ERROR` failures (`HS_NOMEM`,
/// `HS_ARCH_ERROR`, `HS_INVALID`, etc.).
fn isolate_after_error<Db, F>(
    statuses: &mut [EngineRuleStatus],
    subset: &mut Vec<usize>,
    mut err: CompileError,
    compile_fn: &mut F,
) -> Result<Option<Db>, CompileError>
where
    F: FnMut(&[EngineRuleStatus], &[usize]) -> Result<Db, CompileError>,
{
    loop {
        if err.code != HS_COMPILER_ERROR {
            return Err(err);
        }

        if let Ok(expr_idx) = usize::try_from(err.expression)
            && expr_idx < subset.len()
        {
            let rule_idx = subset[expr_idx];
            if !degrade_rule(&mut statuses[rule_idx]) {
                subset.remove(expr_idx);
            }
            if subset.is_empty() {
                return Ok(None);
            }
            match compile_fn(statuses, subset) {
                Ok(db) => return Ok(Some(db)),
                Err(next_err) => {
                    err = next_err;
                    continue;
                }
            }
        }

        if subset.len() == 1 {
            let rule_idx = subset[0];
            if !degrade_rule(&mut statuses[rule_idx]) {
                subset.clear();
                return Ok(None);
            }
            match compile_fn(statuses, subset) {
                Ok(db) => return Ok(Some(db)),
                Err(next_err) => {
                    err = next_err;
                    continue;
                }
            }
        }

        let mid = subset.len() / 2;
        let mut right = subset.split_off(mid);
        let _ = compile_with_isolation(statuses, subset, compile_fn)?;
        let _ = compile_with_isolation(statuses, &mut right, compile_fn)?;
        subset.extend(right);

        // Both halves compiled individually; now converge the combined set without re-splitting.
        loop {
            if subset.is_empty() {
                return Ok(None);
            }
            match compile_fn(statuses, subset) {
                Ok(db) => return Ok(Some(db)),
                Err(comb_err) => {
                    if comb_err.code != HS_COMPILER_ERROR {
                        return Err(comb_err);
                    }
                    if let Ok(expr_idx) = usize::try_from(comb_err.expression)
                        && expr_idx < subset.len()
                    {
                        let rule_idx = subset[expr_idx];
                        if !degrade_rule(&mut statuses[rule_idx]) {
                            subset.remove(expr_idx);
                        }
                    } else if let Some(&som_rule) = subset
                        .iter()
                        .find(|&&idx| statuses[idx] == EngineRuleStatus::SomLeftmost)
                    {
                        statuses[som_rule] = EngineRuleStatus::EndOnly;
                    } else if let Some(dropped) = subset.pop() {
                        statuses[dropped] = EngineRuleStatus::Rejected;
                    }
                }
            }
        }
    }
}

fn compile_rule_specs(rules: &[RuleSpec]) -> SdkResult<VectorscanProgram> {
    if rules.len() > u32::MAX as usize {
        return Err(SdkError::invalid_argument(
            "rule count exceeds u32::MAX limit",
        ));
    }

    let mut prepared = Vec::with_capacity(rules.len());
    let mut statuses = Vec::with_capacity(rules.len());
    let mut active = Vec::with_capacity(rules.len());

    for (idx, rule) in rules.iter().enumerate() {
        if let Ok(c_pat) = CString::new(rule.pattern.as_str()) {
            let initial = if rule.want_som {
                EngineRuleStatus::SomLeftmost
            } else {
                EngineRuleStatus::EndOnly
            };
            prepared.push(PreparedRule {
                c_pattern: Some(c_pat),
                utf8: rule.utf8,
            });
            statuses.push(initial);
            active.push(idx);
        } else {
            prepared.push(PreparedRule {
                c_pattern: None,
                utf8: rule.utf8,
            });
            statuses.push(EngineRuleStatus::Rejected);
        }
    }

    let program_id = NEXT_PROGRAM_ID.fetch_add(1, Ordering::Relaxed);
    let db = compile_with_isolation(&mut statuses, &mut active, &mut |st, act| {
        compile_subset(&prepared, st, act)
    })
    .map_err(|err| map_compile_error(&err))?;

    let Some(db) = db else {
        return Ok(VectorscanProgram {
            program_id,
            template_scratch: None,
            db: None,
            database_bytes: 0,
            scratch_bytes: 0,
            rule_statuses: statuses,
        });
    };

    let database_bytes = db.size_bytes().map_err(|code| {
        SdkError::internal_panic(format!("hs_database_size failed with code {code}"))
    })?;
    let template = db.alloc_scratch().map_err(|code| {
        SdkError::internal_panic(format!("hs_alloc_scratch failed with code {code}"))
    })?;
    let scratch_bytes = template.size_bytes().map_err(|code| {
        SdkError::internal_panic(format!("hs_scratch_size failed with code {code}"))
    })?;

    Ok(VectorscanProgram {
        program_id,
        template_scratch: Some(Mutex::new(template)),
        db: Some(db),
        database_bytes,
        scratch_bytes,
        rule_statuses: statuses,
    })
}

ads_plugin_sdk::export_native_plugin!(
    entry: ads_plugin_entry_v1,
    kind: Engine,
    plugin: VectorscanEnginePlugin,
    id: "ads-engine-vectorscan",
    version: env!("CARGO_PKG_VERSION"),
    flags: ads_plugin::ADS_ABI_MINOR_V1_3,
);

#[cfg(test)]
mod tests {
    use super::*;
    use ads_pattern::{BoundaryRule, Dialect, LinearPattern};
    use ads_plugin::manifest::PluginManifest;
    use serde_json::json;
    use std::path::PathBuf;

    fn compile_json(value: &serde_json::Value) -> VectorscanProgram {
        let plugin = VectorscanEnginePlugin;
        let bytes = serde_json::to_vec(value).expect("serialize rules JSON");
        let payload: RulesPayload = serde_json::from_slice(&bytes).expect("parse rules");
        let rules = match payload {
            RulesPayload::Wrapped { rules } | RulesPayload::List(rules) => rules,
        };
        plugin.probe_platform().expect("probe_platform");
        compile_rule_specs(&rules).expect("compile_rule_specs")
    }

    #[test]
    fn manifest_is_valid_and_platform_probes_ok() {
        let manifest_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("manifest.toml");
        let text = std::fs::read_to_string(&manifest_path).expect("read manifest.toml");
        let manifest =
            PluginManifest::from_toml_unchecked_core(&text).expect("valid manifest.toml");
        assert_eq!(manifest.id, "ads-engine-vectorscan");
        assert_eq!(manifest.kind.as_str(), "engine");
        assert_eq!(manifest.abi.as_str(), "native-c-abi");

        let plugin = VectorscanEnginePlugin;
        plugin
            .probe_platform()
            .expect("host CPU should support Vectorscan");
    }

    #[test]
    fn heavy_email_pattern_degrades_som_to_end_only_and_sets_flag() {
        let plugin = VectorscanEnginePlugin;
        let email_pat = r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}";
        let prog = compile_json(&json!({
            "rules": [
                { "pattern": email_pat, "utf8": false, "want_som": true }
            ]
        }));
        let info = plugin
            .program_info(&prog)
            .expect("program_info")
            .expect("some info");
        assert!(info.database_bytes > 0);
        assert!(info.scratch_bytes > 0);
        assert_eq!(info.rule_statuses, vec![EngineRuleStatus::EndOnly]);

        let mut scratch = plugin.new_scratch(&prog).expect("new_scratch");
        let mut matches = Vec::new();
        let data = b"contact alice.smith+test@example.co.uk for details";
        plugin
            .scan_window(&prog, &mut scratch, data, &mut matches)
            .expect("scan_window");
        assert!(
            !matches.is_empty(),
            "expected at least one match for email pattern"
        );
        for m in &matches {
            assert_eq!(m.rule_index, 0);
            assert!(
                m.is_end_only(),
                "degraded EndOnly rule must emit ADS_ENGINE_MATCH_END_ONLY"
            );
            assert_eq!(
                m.match_flags & ads_plugin::ADS_ENGINE_MATCH_END_ONLY,
                ads_plugin::ADS_ENGINE_MATCH_END_ONLY
            );
        }
    }

    #[test]
    fn invalid_and_nullable_rules_are_isolated_preserving_rule_indices() {
        let plugin = VectorscanEnginePlugin;
        let prog = compile_json(&json!({
            "rules": [
                { "pattern": "alpha", "utf8": false, "want_som": true },
                { "pattern": "(unclosed", "utf8": false, "want_som": true },
                { "pattern": "a*", "utf8": false, "want_som": false },
                { "pattern": "omega", "utf8": false, "want_som": true }
            ]
        }));
        let info = plugin
            .program_info(&prog)
            .expect("program_info")
            .expect("some info");
        assert_eq!(
            info.rule_statuses,
            vec![
                EngineRuleStatus::SomLeftmost,
                EngineRuleStatus::Rejected,
                EngineRuleStatus::Rejected,
                EngineRuleStatus::SomLeftmost,
            ]
        );

        let mut scratch = plugin.new_scratch(&prog).expect("new_scratch");
        let mut matches = Vec::new();
        let data = b"xx alpha yy omega zz";
        plugin
            .scan_window(&prog, &mut scratch, data, &mut matches)
            .expect("scan_window");
        assert_eq!(matches.len(), 2);
        assert_eq!(matches[0].rule_index, 0);
        assert!(!matches[0].is_end_only());
        assert_eq!(&data[matches[0].start..matches[0].end], b"alpha");
        assert_eq!(matches[1].rule_index, 3);
        assert!(!matches[1].is_end_only());
        assert_eq!(&data[matches[1].start..matches[1].end], b"omega");
    }

    #[test]
    fn all_invalid_rules_produce_safe_empty_program() {
        let plugin = VectorscanEnginePlugin;
        let prog = compile_json(&json!({
            "rules": [
                { "pattern": "(unclosed", "utf8": false, "want_som": true },
                { "pattern": "a*", "utf8": false, "want_som": false },
                { "pattern": "bad\0nul", "utf8": false, "want_som": true }
            ]
        }));
        let info = plugin
            .program_info(&prog)
            .expect("program_info")
            .expect("some info");
        assert_eq!(info.database_bytes, 0);
        assert_eq!(info.scratch_bytes, 0);
        assert_eq!(
            info.rule_statuses,
            vec![
                EngineRuleStatus::Rejected,
                EngineRuleStatus::Rejected,
                EngineRuleStatus::Rejected,
            ]
        );

        let mut scratch = plugin.new_scratch(&prog).expect("new_scratch");
        let mut matches = Vec::new();
        plugin
            .scan_window(&prog, &mut scratch, b"anything", &mut matches)
            .expect("scan_window on empty program must succeed");
        assert_eq!(matches.len(), 0);
    }

    #[test]
    fn utf8_cyrillic_and_whitespace_semantics_match_vectorscan_dialect() {
        let plugin = VectorscanEnginePlugin;

        let ws_pat = LinearPattern::parse(r"\s")
            .expect("parse \\s")
            .export(Dialect::Vectorscan, BoundaryRule::default())
            .expect("export \\s");
        let non_ws_pat = LinearPattern::parse(r"\S")
            .expect("parse \\S")
            .export(Dialect::Vectorscan, BoundaryRule::default())
            .expect("export \\S");

        let prog = compile_json(&json!({
            "rules": [
                { "pattern": "паспорт", "utf8": true, "want_som": true },
                { "pattern": "[^0-9]{2}", "utf8": true, "want_som": true },
                { "pattern": ws_pat.core_pattern, "utf8": true, "want_som": true },
                { "pattern": non_ws_pat.core_pattern, "utf8": true, "want_som": true }
            ]
        }));

        let info = plugin
            .program_info(&prog)
            .expect("program_info")
            .expect("some info");
        assert_eq!(info.rule_statuses[0], EngineRuleStatus::SomLeftmost);
        assert_eq!(info.rule_statuses[1], EngineRuleStatus::SomLeftmost);
        assert_eq!(info.rule_statuses[2], EngineRuleStatus::SomLeftmost);
        assert_eq!(info.rule_statuses[3], EngineRuleStatus::SomLeftmost);

        let mut scratch = plugin.new_scratch(&prog).expect("new_scratch");

        // 1. Cyrillic literal + `[^0-9]{2}` on Cyrillic (two 2-byte UTF-8 chars = 4 bytes)
        let text = "123паспорт456";
        let mut matches = Vec::new();
        plugin
            .scan_window(&prog, &mut scratch, text.as_bytes(), &mut matches)
            .expect("scan Cyrillic");
        let lit = matches
            .iter()
            .find(|m| m.rule_index == 0)
            .expect("expected Cyrillic literal match");
        assert_eq!(&text.as_bytes()[lit.start..lit.end], "паспорт".as_bytes());
        let two_chars = matches
            .iter()
            .find(|m| m.rule_index == 1)
            .expect("expected [^0-9]{2} match on Cyrillic");
        assert_eq!(
            &text.as_bytes()[two_chars.start..two_chars.end],
            "па".as_bytes(),
            "UTF-8 mode must count 2 Cyrillic characters (4 bytes), not 2 raw bytes"
        );

        // 2. `\s` must match `\x0B` (vertical tab), NOT U+0085, U+2028, U+2029;
        //    `\S` must match U+0085, U+2028, U+2029.
        let mut vt_matches = Vec::new();
        plugin
            .scan_window(&prog, &mut scratch, b"\x0B", &mut vt_matches)
            .expect("scan \\x0B");
        assert!(
            vt_matches.iter().any(|m| m.rule_index == 2),
            "\\s must match \\x0B"
        );
        assert!(
            !vt_matches.iter().any(|m| m.rule_index == 3),
            "\\S must not match \\x0B"
        );

        for (label, ch) in [
            ("U+0085", "\u{0085}"),
            ("U+2028", "\u{2028}"),
            ("U+2029", "\u{2029}"),
        ] {
            let mut m = Vec::new();
            plugin
                .scan_window(&prog, &mut scratch, ch.as_bytes(), &mut m)
                .expect("scan unicode separator");
            assert!(
                !m.iter().any(|x| x.rule_index == 2),
                "\\s must NOT match {label}"
            );
            assert!(
                m.iter().any(|x| x.rule_index == 3),
                "\\S MUST match {label}"
            );
        }
    }

    #[test]
    fn isolation_handles_negative_expression_and_propagates_non_compiler_errors() {
        // 1. HS_COMPILER_ERROR with expression = -1 isolates bad rule via binary split and
        //    reuses the compiled DB without redundant calls.
        let mut statuses = vec![
            EngineRuleStatus::SomLeftmost,
            EngineRuleStatus::SomLeftmost,
            EngineRuleStatus::SomLeftmost,
        ];
        let mut active = vec![0, 1, 2];
        let db = compile_with_isolation(&mut statuses, &mut active, &mut |st, act| {
            if act.contains(&1) {
                return Err(CompileError {
                    code: HS_COMPILER_ERROR,
                    expression: -1,
                    message: Some(String::from("rule 1 invalid")),
                });
            }
            Ok((act.to_vec(), st.to_vec()))
        })
        .expect("should isolate rule 1")
        .expect("should return compiled db");
        assert_eq!(db.0, vec![0, 2]);
        assert_eq!(
            statuses,
            vec![
                EngineRuleStatus::SomLeftmost,
                EngineRuleStatus::Rejected,
                EngineRuleStatus::SomLeftmost,
            ]
        );

        // 2. Combined-half failure (each half compiles individually, combined fails with
        //    expression = -1 while SOM is enabled -> degrades SOM to EndOnly).
        let mut statuses = vec![EngineRuleStatus::SomLeftmost, EngineRuleStatus::SomLeftmost];
        let mut active = vec![0, 1];
        let db = compile_with_isolation(&mut statuses, &mut active, &mut |st, act| {
            let som_count = act
                .iter()
                .filter(|&&i| st[i] == EngineRuleStatus::SomLeftmost)
                .count();
            if som_count > 1 {
                return Err(CompileError {
                    code: HS_COMPILER_ERROR,
                    expression: -1,
                    message: Some(String::from("combined SOM limit exceeded")),
                });
            }
            Ok(act.to_vec())
        })
        .expect("should degrade one SOM rule")
        .expect("should return combined db");
        assert_eq!(db, vec![0, 1]);
        assert_eq!(
            statuses,
            vec![EngineRuleStatus::EndOnly, EngineRuleStatus::SomLeftmost]
        );

        // 3. Non-compiler errors (HS_NOMEM / HS_ARCH_ERROR) propagate immediately without
        //    degrading or rejecting valid rules.
        for code in [ffi::HS_NOMEM, HS_ARCH_ERROR] {
            let mut statuses = vec![EngineRuleStatus::SomLeftmost, EngineRuleStatus::EndOnly];
            let mut active = vec![0, 1];
            let err = compile_with_isolation(&mut statuses, &mut active, &mut |_st, _act| {
                Err::<(), CompileError>(CompileError {
                    code,
                    expression: -1,
                    message: Some(String::from("fatal")),
                })
            })
            .expect_err("non-compiler error must propagate");
            assert_eq!(err.code, code);
            assert_eq!(
                statuses,
                vec![EngineRuleStatus::SomLeftmost, EngineRuleStatus::EndOnly],
                "statuses must remain untouched on non-compiler error"
            );
            let sdk_err = map_compile_error(&err);
            if code == HS_ARCH_ERROR {
                assert_eq!(sdk_err.status(), ads_plugin::ADS_ERR_UNSUPPORTED);
            }
        }
    }

    #[test]
    fn mismatched_program_and_scratch_is_rejected() {
        let plugin = VectorscanEnginePlugin;
        let prog_a = compile_json(&json!({
            "rules": [{ "pattern": "alpha", "utf8": false, "want_som": true }]
        }));
        let prog_b = compile_json(&json!({
            "rules": [{ "pattern": "beta", "utf8": false, "want_som": true }]
        }));
        let mut scratch_b = plugin.new_scratch(&prog_b).expect("scratch_b");
        let mut matches = Vec::new();
        let err = plugin
            .scan_window(&prog_a, &mut scratch_b, b"alpha beta", &mut matches)
            .expect_err("mismatched scratch must be rejected");
        assert!(
            err.message().contains("does not belong"),
            "unexpected error: {err:?}"
        );
    }
}
