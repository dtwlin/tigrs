// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 David Lin <dtwlin@gmail.com>

//! Production maintenance regression tests for `tigrs-core` (`BUG-01`..`BUG-04`).

use std::process::Command;
use tigrs_core::error::TigError;
use tigrs_core::{MacroContext, verify_shell_safety};

fn sample_ctx(branch: &str) -> MacroContext {
    let mut ctx = MacroContext::new();
    ctx.branch = Some(branch.to_string());
    ctx
}

#[cfg(unix)]
fn run_available_posix_shells(cmd: &str) -> Vec<(String, String)> {
    let mut outputs = Vec::new();
    for (label, bin, extra_args) in [
        ("sh", "/bin/sh", &[][..]),
        ("dash", "dash", &[][..]),
        ("bash --posix", "bash", &["--posix"][..]),
    ] {
        let mut proc = Command::new(bin);
        proc.args(extra_args).args(["-c", cmd]);
        if let Ok(out) = proc.output() {
            assert!(
                out.status.success(),
                "{label} failed for `{cmd}`: stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
            outputs.push((
                label.to_string(),
                String::from_utf8_lossy(&out.stdout).into_owned(),
            ));
        }
    }
    assert!(
        !outputs.is_empty(),
        "at least /bin/sh must be executable on Unix"
    );
    outputs
}

/// BUG-01: Command injection (RCE) via POSIX arithmetic expansion `$((...))`.
#[test]
fn bug_01_arith_expansion_rce() {
    let ctx = sample_ctx("safe$(id)");

    let malicious_templates = [
        "echo $(( %(branch) ))",
        "echo \"$(( %(branch) ))\"",
        "echo $(( $(printf '%s' %(branch)) ))",
        "echo $\\\n(( %(branch) ))",
        "echo $(\\\n( %(branch) ))",
    ];
    for tmpl in malicious_templates {
        let res = ctx.expand(tmpl, |_| None);
        assert!(
            matches!(res, Err(TigError::Command(_))),
            "BUG-01: expected Err(TigError::Command) for `{tmpl}`, got {res:?}"
        );
    }

    let unsafe_commands = [
        "echo $(( '$(id)' ))",
        "echo \"$(( '$(id)' ))\"",
        "echo \"$((printf '\"'); printf hi)\"",
    ];
    for cmd in unsafe_commands {
        let res = verify_shell_safety(cmd);
        assert!(
            matches!(res, Err(TigError::Command(_))),
            "BUG-01: verify_shell_safety must reject `{cmd}`, got {res:?}"
        );
    }

    // Benign arithmetic without quotes/macros and space-separated subshells remain valid.
    let safe_cases = [
        ("printf '%s' $((1 + 2)) %(branch)", "3safe$(id)"),
        ("printf '%s' $((1 << 2)) %(branch)", "4safe$(id)"),
        ("printf '%s' $( (printf '%s' %(branch)) )", "safe$(id)"),
    ];
    for (tmpl, expected) in safe_cases {
        let expanded = ctx
            .expand(tmpl, |_| None)
            .unwrap_or_else(|e| panic!("safe template `{tmpl}` must expand: {e}"));
        verify_shell_safety(&expanded)
            .unwrap_or_else(|e| panic!("safe expanded `{expanded}` must pass safety: {e}"));
        #[cfg(unix)]
        for (shell, stdout) in run_available_posix_shells(&expanded) {
            assert_eq!(
                stdout, expected,
                "shell `{shell}` produced unexpected output for `{expanded}`"
            );
        }
    }
}

/// BUG-02: Command injection (RCE) via POSIX here-documents (`<<` / `<<-`).
#[test]
fn bug_02_heredoc_rce() {
    let ctx = sample_ctx("safe$(id)");

    let heredoc_templates = [
        "cat <<EOF\n%(branch)\nEOF",
        "cat <<-EOF\n\t%(branch)\nEOF",
        "cat <<'EOF'\n\"\nEOF\nprintf '%s' %(branch) '\" #'",
        "cat <\\\n<EOF\n%(branch)\nEOF",
        "cat <<%(branch)",
    ];
    for tmpl in heredoc_templates {
        let res = ctx.expand(tmpl, |_| None);
        assert!(
            matches!(res, Err(TigError::Command(_))),
            "BUG-02: ctx.expand must reject heredoc `{tmpl}`, got {res:?}"
        );
        let cmd = tmpl.replace("%(branch)", "'safe'");
        let safe_res = verify_shell_safety(&cmd);
        assert!(
            matches!(safe_res, Err(TigError::Command(_))),
            "BUG-02: verify_shell_safety must reject heredoc `{cmd}`, got {safe_res:?}"
        );
    }

    assert!(
        matches!(verify_shell_safety("cat <<"), Err(TigError::Command(_))),
        "BUG-02: trailing `<<` must be rejected by verify_shell_safety"
    );

    // Single `<` redirection and Bash `<<<` here-string remain valid.
    for safe_tmpl in ["cat </dev/null; printf '%s' %(branch)", "cat <<< %(branch)"] {
        let expanded = ctx
            .expand(safe_tmpl, |_| None)
            .unwrap_or_else(|e| panic!("safe template `{safe_tmpl}` must expand: {e}"));
        verify_shell_safety(&expanded)
            .unwrap_or_else(|e| panic!("safe expanded `{expanded}` must pass safety: {e}"));
    }
}

/// BUG-03: Cross-shell quote-desync RCE via `'` / `$'` inside double-quoted `"${...}"`.
#[test]
fn bug_03_double_quoted_param_expansion_rce() {
    let ctx = sample_ctx("safe$(id)");

    let malicious_templates = [
        "printf '%s' \"${X:-'}\" 'a}' %(branch) '\" #'",
        "printf '%s' \"${X:-can't}\" %(branch)",
        "printf '%s' \"${X:-$'}'}\" %(branch)",
        "printf '%s' \"${X:-${Y:-'a'}}\" %(branch)",
    ];
    for tmpl in malicious_templates {
        let res = ctx.expand(tmpl, |_| None);
        assert!(
            matches!(res, Err(TigError::Command(_))),
            "BUG-03: ctx.expand must reject `{tmpl}`, got {res:?}"
        );
        let cmd = tmpl.replace("%(branch)", "'safe'");
        let safe_res = verify_shell_safety(&cmd);
        assert!(
            matches!(safe_res, Err(TigError::Command(_))),
            "BUG-03: verify_shell_safety must reject `{cmd}`, got {safe_res:?}"
        );
    }

    // Safe forms remain accepted and produce identical literal output across POSIX shells.
    let safe_cases = [
        ("printf '%s' \"${X:-\"it's\"}\" %(branch)", "it'ssafe$(id)"),
        (
            "printf '%s' \"${X:-$(printf '%s' 'ok')}\" %(branch)",
            "oksafe$(id)",
        ),
        ("printf '%s' ${X:-'ok'} %(branch)", "oksafe$(id)"),
    ];
    for (tmpl, expected) in safe_cases {
        let expanded = ctx
            .expand(tmpl, |_| None)
            .unwrap_or_else(|e| panic!("safe template `{tmpl}` must expand: {e}"));
        verify_shell_safety(&expanded)
            .unwrap_or_else(|e| panic!("safe expanded `{expanded}` must pass safety: {e}"));
        #[cfg(unix)]
        for (shell, stdout) in run_available_posix_shells(&expanded) {
            assert_eq!(
                stdout, expected,
                "shell `{shell}` produced unexpected output for `{expanded}`"
            );
        }
    }
}

/// BUG-04: Cross-shell parser-differential RCE via `\'` inside `$'...'` on `/bin/sh` (`dash`).
#[test]
fn bug_04_ansi_c_escaped_quote_dash_rce() {
    let ctx = sample_ctx("$(echo INJECTED)'");

    let malicious_templates = [
        "printf '%s' $'a\\'' %(branch)",
        "printf '%s' $'a\\\\\\'' %(branch)",
        "printf '%s' $'a\\'' \" %(branch) \" # '",
        "printf '%s' $\\\n'a\\'' %(branch)",
    ];
    for tmpl in malicious_templates {
        let res = ctx.expand(tmpl, |_| None);
        assert!(
            matches!(res, Err(TigError::Command(_))),
            "BUG-04: ctx.expand must reject `{tmpl}`, got {res:?}"
        );
        let cmd = tmpl.replace("%(branch)", "'safe'");
        let safe_res = verify_shell_safety(&cmd);
        assert!(
            matches!(safe_res, Err(TigError::Command(_))),
            "BUG-04: verify_shell_safety must reject `{cmd}`, got {safe_res:?}"
        );
    }

    // Portable `$'...'` without `\'` remains accepted.
    for safe_tmpl in [
        "printf '%s' $'a\\n' %(branch)",
        "printf '%s' $'a\\\\' %(branch)",
    ] {
        let expanded = ctx
            .expand(safe_tmpl, |_| None)
            .unwrap_or_else(|e| panic!("portable template `{safe_tmpl}` must expand: {e}"));
        verify_shell_safety(&expanded)
            .unwrap_or_else(|e| panic!("portable expanded `{expanded}` must pass safety: {e}"));
    }
}

/// BUG-40: Unquoted `#` comment inside `$((...))` causes arithmetic-frame desync and live RCE.
#[test]
fn bug_40_arith_hash_comment_rce_rejected() {
    let ctx = sample_ctx("safe$(id)");

    let malicious_templates = [
        "echo \"$(( true # ))\necho %(branch) ) )\"",
        "echo \"$(( 1 + # ))\necho %(branch) ) )\"",
        "echo $(( true # ))\necho %(branch) ) )",
    ];
    for tmpl in malicious_templates {
        let res = ctx.expand(tmpl, |_| None);
        assert!(
            matches!(res, Err(TigError::Command(_))),
            "BUG-40: ctx.expand must reject arithmetic `#` comment `{tmpl}`, got {res:?}"
        );
        let cmd = tmpl.replace("%(branch)", "'safe'");
        let safe_res = verify_shell_safety(&cmd);
        assert!(
            matches!(safe_res, Err(TigError::Command(_))),
            "BUG-40: verify_shell_safety must reject arithmetic `#` comment `{cmd}`, got {safe_res:?}"
        );
    }

    // Benign base-N literals inside `$((...))` (`cur_word_start == false`) remain accepted.
    for safe_tmpl in [
        "echo $((16#ff + 1)) %(branch)",
        "echo $((2#1010 + 16#ff)) %(branch)",
    ] {
        let expanded = ctx
            .expand(safe_tmpl, |_| None)
            .unwrap_or_else(|e| panic!("benign base-N template `{safe_tmpl}` must expand: {e}"));
        verify_shell_safety(&expanded).unwrap_or_else(|e| {
            panic!("benign base-N expanded `{expanded}` must pass safety: {e}")
        });
    }
}

/// BUG-41: Untracked bare `(( ... ))` arithmetic commands and legacy `$[ ... ]` allow live RCE.
#[test]
fn bug_41_bare_double_paren_and_legacy_dollar_bracket_rce_rejected() {
    let ctx = sample_ctx("safe$(id)");

    let malicious_templates = [
        "(( %(branch) ))",
        "if (( %(branch) )); then true; fi",
        "for (( i=%(branch); i<1; i++ )); do true; done",
        "(\\\n( %(branch) ))",
        "echo $( (( %(branch) )) )",
        "echo $[ %(branch) ]",
        "echo \"$[ %(branch) ]\"",
        "echo $\\\n[ %(branch) ]",
    ];
    for tmpl in malicious_templates {
        let res = ctx.expand(tmpl, |_| None);
        assert!(
            matches!(res, Err(TigError::Command(_))),
            "BUG-41: ctx.expand must reject `{tmpl}`, got {res:?}"
        );
        let cmd = tmpl.replace("%(branch)", "'$(id)'");
        let safe_res = verify_shell_safety(&cmd);
        assert!(
            matches!(safe_res, Err(TigError::Command(_))),
            "BUG-41: verify_shell_safety must reject `{cmd}`, got {safe_res:?}"
        );
    }

    // Benign space-separated subshells and quote-free/macro-free arithmetic commands stay valid.
    for safe_tmpl in [
        "( (printf '%s' %(branch)) )",
        "for (( i=0; i<3; i++ )); do printf '%s' %(branch); done",
        "(( 1 + 2 )); printf '%s' %(branch)",
    ] {
        let expanded = ctx
            .expand(safe_tmpl, |_| None)
            .unwrap_or_else(|e| panic!("safe template `{safe_tmpl}` must expand: {e}"));
        verify_shell_safety(&expanded)
            .unwrap_or_else(|e| panic!("safe expanded `{expanded}` must pass safety: {e}"));
    }
}

/// BUG-42: `function <name> { case`, `coproc [name] case`, and `time -p case` bypass
/// `CASE_IN_CMDSUB` inside `$(...)`.
#[test]
fn bug_42_function_coproc_time_case_in_cmdsub_rce_rejected() {
    let ctx = sample_ctx("safe$(id)");

    let malicious_templates = [
        "echo $(function f { case x in x) echo \"'%(branch)'\";; esac; }; f)",
        "echo $(function very_long_function_name { case x in x) echo \"'%(branch)'\";; esac; })",
        "echo $(function f case x in x) echo \"'%(branch)'\";; esac)",
        "echo $(coproc case x in x) echo \"'%(branch)'\";; esac)",
        "echo $(coproc MYCOPROCSLUG { case x in x) echo \"'%(branch)'\";; esac; })",
        "echo $(time -p case x in x) echo \"'%(branch)'\";; esac)",
        "echo $(time -- case x in x) echo \"'%(branch)'\";; esac)",
    ];
    for tmpl in malicious_templates {
        let res = ctx.expand(tmpl, |_| None);
        assert!(
            matches!(res, Err(TigError::Command(_))),
            "BUG-42: ctx.expand must reject `{tmpl}`, got {res:?}"
        );
        let cmd = tmpl.replace("%(branch)", "safe");
        let safe_res = verify_shell_safety(&cmd);
        assert!(
            matches!(safe_res, Err(TigError::Command(_))),
            "BUG-42: verify_shell_safety must reject `{cmd}`, got {safe_res:?}"
        );
    }

    // Benign argument `case` (not at command position) remains accepted.
    let expanded = ctx
        .expand("echo $(echo case %(branch))", |_| None)
        .expect("benign argument `case` inside $(...) must expand");
    verify_shell_safety(&expanded).expect("benign argument `case` must pass safety");
}

/// BUG-50: POSIX `for`/`select` without `;` before `do` and compound closers (`}`, `fi`,
/// `done`, `]]`) followed directly by `then`/`do` bypass `CASE_IN_CMDSUB` inside `$(...)`.
#[test]
fn bug_50_posix_for_select_and_compound_closers_case_in_cmdsub_rce_rejected() {
    let ctx = sample_ctx("safe$(id)");

    let malicious_templates = [
        "echo \"$(for x do case a in a) : '\"';; esac; done)\" %(branch) ' # \"'",
        "echo \"$(select x do case a in a) : '\"';; esac; done)\" %(branch) ' # \"'",
        "echo \"$(if { true; } then case a in a) : '\"';; esac; fi)\" %(branch) ' # \"'",
        "echo \"$(while { true; } do case a in a) : '\"';; esac; break; done)\" %(branch) ' # \"'",
        "echo \"$(if if true; then true; fi then case a in a) : '\"';; esac; fi)\" %(branch) ' # \"'",
        "echo \"$(if while false; do :; done then case a in a) : '\"';; esac; fi)\" %(branch) ' # \"'",
        "echo \"$(if [[ 1 ]] then case a in a) : '\"';; esac; fi)\" %(branch) ' # \"'",
    ];
    for tmpl in malicious_templates {
        let res = ctx.expand(tmpl, |_| None);
        assert!(
            matches!(res, Err(TigError::Command(_))),
            "BUG-50: ctx.expand must reject `{tmpl}`, got {res:?}"
        );
        let cmd = tmpl.replace("%(branch)", "'safe'");
        let safe_res = verify_shell_safety(&cmd);
        assert!(
            matches!(safe_res, Err(TigError::Command(_))),
            "BUG-50: verify_shell_safety must reject `{cmd}`, got {safe_res:?}"
        );
    }

    // Benign `for` loops using `case` as an item or loop variable name remain accepted.
    for safe_tmpl in [
        "echo \"$(for x in case; do printf '%s' %(branch); done)\"",
        "echo \"$(for case in a; do printf '%s' %(branch); done)\"",
    ] {
        let expanded = ctx
            .expand(safe_tmpl, |_| None)
            .unwrap_or_else(|e| panic!("benign template `{safe_tmpl}` must expand: {e}"));
        verify_shell_safety(&expanded)
            .unwrap_or_else(|e| panic!("benign expanded `{expanded}` must pass safety: {e}"));
    }
}
