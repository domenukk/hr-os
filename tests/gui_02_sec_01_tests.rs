//! Integration tests for GUI-02 (Isolated Stack Catch Barriers for JS Script Execution)
//! and SEC-01 (Origin Token Capability Isolation & Sandbox Rules for Window Frames & Client IPC Channels).

use hr_lang::{
    interpreter::{env::Env, interpret_with_env},
    lexer::tokenize,
    parser::parse,
};

fn run_ok(source: &str) -> Vec<String> {
    let tokens = tokenize(source).expect("tokenize failed");
    let program = parse(tokens).expect("parse failed");
    let mut env = Env::new();
    interpret_with_env(&program, &mut env).expect("interpret failed");
    env.get_output().to_vec()
}

// ══════════════════════════════════════════════════════════════════
//  GUI-02: JS Isolated Stack Catch Barrier Tests
// ══════════════════════════════════════════════════════════════════

#[test]
fn test_gui02_isolated_stack_catch_barrier_success() {
    let code = concat!(
        r#"
        jk barrier_status ~> 0 >_<

        cook browser_app_eval_js_isolated |d-_-b src_val| ~> d-_-b {uwu}
            barrier_status ~> 1 >_<

            vibe src_val "#,
        "=_=",
        r#" 0 {uwu}
                barrier_status ~> 0 >_<
                cooked 0 >_<
            {owo}

            fr d-_-b res ~> src_val +_+ 40 >_<
            barrier_status ~> 0 >_<
            cooked res >_<
        {owo}

        jk res ~> browser_app_eval_js_isolated 2 // >_<
        ngl res >_<
        ngl barrier_status >_<
    "#
    );
    let out = run_ok(code);
    assert_eq!(out, vec!["42", "0"]);
}

#[test]
fn test_gui02_isolated_stack_catch_barrier_error_trap() {
    let code = concat!(
        r#"
        jk trap_caught ~> 0 >_<

        cook browser_eval_js_isolated |d-_-b src_val| ~> d-_-b {uwu}
            vibe src_val "#,
        "=_=",
        r#" 0 {uwu}
                trap_caught ~> 1 >_<
                cooked 0 >_<
            {owo}

            cooked src_val >_<
        {owo}

        jk res ~> browser_eval_js_isolated 0 // >_<
        ngl res >_<
        ngl trap_caught >_<
    "#
    );
    let out = run_ok(code);
    assert_eq!(out, vec!["0", "1"]);
}

// ══════════════════════════════════════════════════════════════════
//  SEC-01: Window Frame Origin Token & Sandbox Rule Enforcement Tests
// ══════════════════════════════════════════════════════════════════

#[test]
fn test_sec01_window_origin_token_tagging() {
    let code = r#"
        cook desktop_set_window_origin |d-_-b win_id, $_$ origin_str| ~> $_$ {uwu}
            cooked origin_str >_<
        {owo}

        jk orig ~> desktop_set_window_origin 1 / {{http://localhost:8080}} // >_<
        ngl orig >_<
    "#;
    let out = run_ok(code);
    assert_eq!(out, vec!["http://localhost:8080"]);
}

#[test]
fn test_sec01_sandbox_enforcement_same_origin() {
    let code = concat!(
        r#"
        og d-_-b SANDBOX_ALLOW_SCRIPTS  ~> 1 >_<
        og d-_-b SANDBOX_ALLOW_FORMS    ~> 2 >_<

        cook desktop_enforce_sandbox_ipc |$_$ win_origin, $_$ caller_origin, d-_-b sb_flags, d-_-b req_action| ~> d-_-b {uwu}
            vibe caller_origin "#,
        "=_=",
        r#" win_origin {uwu}
                cooked 1 >_<
            {owo}

            vibe req_action "#,
        "=_=",
        r#" 1 {uwu}
                vibe (sb_flags &> SANDBOX_ALLOW_SCRIPTS) "#,
        "!_=",
        r#" 0 {uwu}
                    cooked 1 >_<
                {owo}
                cooked 0 >_<
            {owo}
            vibe req_action "#,
        "=_=",
        r#" 2 {uwu}
                vibe (sb_flags &> SANDBOX_ALLOW_FORMS) "#,
        "!_=",
        r#" 0 {uwu}
                    cooked 1 >_<
                {owo}
                cooked 0 >_<
            {owo}
            cooked 1 >_<
        {owo}

        jk win_origin ~> {{http://a.com:80}} >_<
        jk caller_origin ~> {{http://a.com:80}} >_<
        ngl desktop_enforce_sandbox_ipc win_origin / caller_origin / 0 / 1 // >_<
    "#
    );
    let out = run_ok(code);
    assert_eq!(out, vec!["1"]);
}

#[test]
fn test_sec01_sandbox_enforcement_cross_origin_denied() {
    let code = concat!(
        r#"
        og d-_-b SANDBOX_ALLOW_SCRIPTS  ~> 1 >_<
        og d-_-b SANDBOX_ALLOW_FORMS    ~> 2 >_<

        cook desktop_enforce_sandbox_ipc |$_$ win_origin, $_$ caller_origin, d-_-b sb_flags, d-_-b req_action| ~> d-_-b {uwu}
            vibe caller_origin "#,
        "=_=",
        r#" win_origin {uwu}
                cooked 1 >_<
            {owo}

            vibe req_action "#,
        "=_=",
        r#" 1 {uwu}
                vibe (sb_flags &> SANDBOX_ALLOW_SCRIPTS) "#,
        "!_=",
        r#" 0 {uwu}
                    cooked 1 >_<
                {owo}
                cooked 0 >_<
            {owo}
            vibe req_action "#,
        "=_=",
        r#" 2 {uwu}
                vibe (sb_flags &> SANDBOX_ALLOW_FORMS) "#,
        "!_=",
        r#" 0 {uwu}
                    cooked 1 >_<
                {owo}
                cooked 0 >_<
            {owo}
            cooked 1 >_<
        {owo}

        jk win_origin ~> {{http://a.com:80}} >_<
        jk caller_origin ~> {{http://b.com:80}} >_<
        ngl desktop_enforce_sandbox_ipc win_origin / caller_origin / 0 / 1 // >_<
    "#
    );
    let out = run_ok(code);
    assert_eq!(out, vec!["0"]);
}

#[test]
fn test_sec01_sandbox_enforcement_cross_origin_allowed_by_flags() {
    let code = concat!(
        r#"
        og d-_-b SANDBOX_ALLOW_SCRIPTS  ~> 1 >_<
        og d-_-b SANDBOX_ALLOW_FORMS    ~> 2 >_<

        cook desktop_enforce_sandbox_ipc |$_$ win_origin, $_$ caller_origin, d-_-b sb_flags, d-_-b req_action| ~> d-_-b {uwu}
            vibe caller_origin "#,
        "=_=",
        r#" win_origin {uwu}
                cooked 1 >_<
            {owo}

            vibe req_action "#,
        "=_=",
        r#" 1 {uwu}
                vibe (sb_flags &> SANDBOX_ALLOW_SCRIPTS) "#,
        "!_=",
        r#" 0 {uwu}
                    cooked 1 >_<
                {owo}
                cooked 0 >_<
            {owo}
            vibe req_action "#,
        "=_=",
        r#" 2 {uwu}
                vibe (sb_flags &> SANDBOX_ALLOW_FORMS) "#,
        "!_=",
        r#" 0 {uwu}
                    cooked 1 >_<
                {owo}
                cooked 0 >_<
            {owo}
            cooked 1 >_<
        {owo}

        jk win_origin ~> {{http://a.com:80}} >_<
        jk caller_origin ~> {{http://b.com:80}} >_<
        ngl desktop_enforce_sandbox_ipc win_origin / caller_origin / 1 / 1 // >_<
        ngl desktop_enforce_sandbox_ipc win_origin / caller_origin / 1 / 2 // >_<
    "#
    );
    let out = run_ok(code);
    assert_eq!(out, vec!["1", "0"]);
}
