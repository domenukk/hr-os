//! Integration tests for the userspace HR-Lang compiler (compiler.hr).
//!
//! These tests verify the meta-compiler pipeline: HR-Lang code that
//! tokenizes, analyzes, and interprets HR-Lang programs. Each test
//! runs the compiler.hr functions through the interpreter to prove
//! the compilation pipeline works end-to-end.

use hr_lang::{
    interpreter::{env::Env, interpret_with_env},
    lexer::tokenize,
    parser::parse,
};

/// Run a full pipeline and return captured output lines.
fn run_program(source: &str) -> Result<Vec<String>, String> {
    let tokens = tokenize(source).map_err(|e| {
        format!(
            "Lexer error: {}",
            e.iter()
                .map(|err| format!("{err}"))
                .collect::<Vec<_>>()
                .join("; ")
        )
    })?;
    let program = parse(tokens).map_err(|e| {
        format!(
            "Parser error: {}",
            e.iter()
                .map(|err| format!("{err}"))
                .collect::<Vec<_>>()
                .join("; ")
        )
    })?;
    let mut env = Env::new();
    interpret_with_env(&program, &mut env).map_err(|e| {
        format!(
            "Interpreter error: {}",
            e.iter()
                .map(|err| format!("{err}"))
                .collect::<Vec<_>>()
                .join("; ")
        )
    })?;
    Ok(env.get_output().to_vec())
}

fn run_ok(source: &str) -> Vec<String> {
    match run_program(source) {
        Ok(output) => output,
        Err(e) => panic!("Expected program to succeed, got error:\n{e}\n\nSource:\n{source}"),
    }
}

/// The compiler.hr source, loaded at compile time so tests are self-contained.
const COMPILER_SOURCE: &str = include_str!("../boot/src/apps/compiler.hr");

/// Strip the trailing entry-point call so we can use compiler.hr as a library.
fn compiler_library_source() -> String {
    COMPILER_SOURCE
        .lines()
        .filter(|line| {
            let trimmed = line.trim();
            trimmed != "compiler_demo // >_<"
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Build test source: compiler library + test code
fn with_compiler(test_code: &str) -> String {
    let mut source = compiler_library_source();
    source.push('\n');
    source.push_str(test_code);
    source
}

// ═══════════════════════════════════════════════════════════════
//  Test: compiler.hr file loads and parses successfully
// ═══════════════════════════════════════════════════════════════

#[test]
fn test_compiler_file_parses() {
    let source = compiler_library_source();
    let tokens = tokenize(&source).expect("compiler.hr should tokenize");
    let _program = parse(tokens).expect("compiler.hr should parse");
}

// ═══════════════════════════════════════════════════════════════
//  Test: compiler.hr runs the full demo without errors
// ═══════════════════════════════════════════════════════════════

#[test]
fn test_compiler_demo_runs_successfully() {
    let output = run_ok(COMPILER_SOURCE);
    assert!(
        output.iter().any(|line| line.contains("HR-Lang Compiler")),
        "Expected banner in output, got: {output:?}"
    );
    assert!(
        output
            .iter()
            .any(|line| line.contains("All demos completed")),
        "Expected completion message in output, got: {output:?}"
    );
}

// ═══════════════════════════════════════════════════════════════
//  Test: tokenizer classifies keywords correctly
// ═══════════════════════════════════════════════════════════════

#[test]
fn test_compiler_keyword_detection() {
    let output = run_ok(&with_compiler(
        r#"
        jk CompileResult result ~> compile_and_analyze {{{og jk ngl vibe}}} // >_<
        ngl result's keyword_count >_<
    "#,
    ));
    assert_eq!(
        output.last().unwrap(),
        "4",
        "Expected 4 keywords (og, jk, ngl, vibe), got: {output:?}"
    );
}

#[test]
fn test_compiler_identifier_detection() {
    let output = run_ok(&with_compiler(
        r#"
        jk CompileResult result ~> compile_and_analyze {{{og answer 42 ngl answer}}} // >_<
        ngl result's ident_count >_<
    "#,
    ));
    assert_eq!(
        output.last().unwrap(),
        "2",
        "Expected 2 identifiers (answer appears twice), got: {output:?}"
    );
}

#[test]
fn test_compiler_integer_detection() {
    let output = run_ok(&with_compiler(
        r#"
        jk CompileResult result ~> compile_and_analyze {{{jk x 42 jk y 10}}} // >_<
        ngl result's int_count >_<
    "#,
    ));
    assert_eq!(
        output.last().unwrap(),
        "2",
        "Expected 2 integers (42, 10), got: {output:?}"
    );
}

#[test]
fn test_compiler_operator_detection() {
    let output = run_ok(&with_compiler(
        r#"
        jk CompileResult result ~> compile_and_analyze {{{x +_+ y -_- z *_* w}}} // >_<
        ngl result's op_count >_<
    "#,
    ));
    assert_eq!(
        output.last().unwrap(),
        "3",
        "Expected 3 operators (+_+, -_-, *_*), got: {output:?}"
    );
}

#[test]
fn test_compiler_total_token_count() {
    let output = run_ok(&with_compiler(
        r#"
        jk CompileResult result ~> compile_and_analyze {{{og answer 42 ngl answer}}} // >_<
        ngl result's token_count >_<
    "#,
    ));
    assert_eq!(
        output.last().unwrap(),
        "5",
        "Expected 5 tokens (og, answer, 42, ngl, answer), got: {output:?}"
    );
}

#[test]
fn test_compiler_success_flag() {
    let output = run_ok(&with_compiler(
        r#"
        jk CompileResult result ~> compile_and_analyze {{{og x 42}}} // >_<
        ngl result's ok >_<
    "#,
    ));
    assert_eq!(
        output.last().unwrap(),
        "love",
        "Expected success=love, got: {output:?}"
    );
}

// ═══════════════════════════════════════════════════════════════
//  Test: binary operation evaluation
// ═══════════════════════════════════════════════════════════════

#[test]
fn test_compiler_eval_addition() {
    let output = run_ok(&with_compiler(
        r#"
        ngl eval_binop 10 / BINOP_ADD / 32 // >_<
    "#,
    ));
    assert_eq!(output.last().unwrap(), "42", "10 + 32 should be 42");
}

#[test]
fn test_compiler_eval_subtraction() {
    let output = run_ok(&with_compiler(
        r#"
        ngl eval_binop 100 / BINOP_SUB / 42 // >_<
    "#,
    ));
    assert_eq!(output.last().unwrap(), "58", "100 - 42 should be 58");
}

#[test]
fn test_compiler_eval_multiplication() {
    let output = run_ok(&with_compiler(
        r#"
        ngl eval_binop 6 / BINOP_MUL / 7 // >_<
    "#,
    ));
    assert_eq!(output.last().unwrap(), "42", "6 * 7 should be 42");
}

#[test]
fn test_compiler_eval_division() {
    let output = run_ok(&with_compiler(
        r#"
        ngl eval_binop 100 / BINOP_DIV / 4 // >_<
    "#,
    ));
    assert_eq!(output.last().unwrap(), "25", "100 / 4 should be 25");
}

#[test]
fn test_compiler_eval_division_by_zero() {
    let output = run_ok(&with_compiler(
        r#"
        ngl eval_binop 42 / BINOP_DIV / 0 // >_<
    "#,
    ));
    assert_eq!(
        output.last().unwrap(),
        "0",
        "Division by zero should return 0"
    );
}

// ═══════════════════════════════════════════════════════════════
//  Test: expression interpreter
// ═══════════════════════════════════════════════════════════════

#[test]
fn test_compiler_interpret_addition() {
    let output = run_ok(&with_compiler(
        r#"
        ngl interpret_expr {{{10 +_+ 20}}} // >_<
    "#,
    ));
    assert_eq!(
        output.last().unwrap(),
        "30",
        "interpret_expr '10 +_+ 20' should be 30"
    );
}

#[test]
fn test_compiler_interpret_multiplication() {
    let output = run_ok(&with_compiler(
        r#"
        ngl interpret_expr {{{7 *_* 6}}} // >_<
    "#,
    ));
    assert_eq!(
        output.last().unwrap(),
        "42",
        "interpret_expr '7 *_* 6' should be 42"
    );
}

#[test]
fn test_compiler_interpret_single_value() {
    let output = run_ok(&with_compiler(
        r#"
        ngl interpret_expr {{{42}}} // >_<
    "#,
    ));
    assert_eq!(
        output.last().unwrap(),
        "42",
        "interpret_expr '42' should be 42"
    );
}

#[test]
fn test_compiler_interpret_subtraction() {
    let output = run_ok(&with_compiler(
        r#"
        ngl interpret_expr {{{100 -_- 42}}} // >_<
    "#,
    ));
    assert_eq!(
        output.last().unwrap(),
        "58",
        "interpret_expr '100 -_- 42' should be 58"
    );
}

// ═══════════════════════════════════════════════════════════════
//  Test: helper functions
// ═══════════════════════════════════════════════════════════════

#[test]
fn test_compiler_is_keyword_positive() {
    let output = run_ok(&with_compiler(
        r#"
        ngl is_keyword {{{og}}} // >_<
        ngl is_keyword {{{jk}}} // >_<
        ngl is_keyword {{{ngl}}} // >_<
        ngl is_keyword {{{vibe}}} // >_<
        ngl is_keyword {{{cook}}} // >_<
    "#,
    ));
    assert!(
        output.iter().all(|line| line == "love"),
        "All keyword checks should return love, got: {output:?}"
    );
}

#[test]
fn test_compiler_is_keyword_negative() {
    let output = run_ok(&with_compiler(
        r#"
        ngl is_keyword {{{foo}}} // >_<
        ngl is_keyword {{{bar}}} // >_<
        ngl is_keyword {{{x}}} // >_<
    "#,
    ));
    assert!(
        output.iter().all(|line| line == "nah"),
        "Non-keyword checks should return nah, got: {output:?}"
    );
}

#[test]
fn test_compiler_is_operator() {
    let output = run_ok(&with_compiler(
        r#"
        ngl is_operator {{{+_+}}} // >_<
        ngl is_operator {{{-_-}}} // >_<
        ngl is_operator {{{*_*}}} // >_<
        ngl is_operator {{{/_/}}} // >_<
        ngl is_operator {{{foo}}} // >_<
    "#,
    ));
    assert_eq!(output[0], "love", "+_+ should be operator");
    assert_eq!(output[1], "love", "-_- should be operator");
    assert_eq!(output[2], "love", "*_* should be operator");
    assert_eq!(output[3], "love", "/_/ should be operator");
    assert_eq!(output[4], "nah", "foo should not be operator");
}

#[test]
fn test_compiler_word_to_num() {
    let output = run_ok(&with_compiler(
        r#"
        ngl word_to_num {{{42}}} // >_<
        ngl word_to_num {{{0}}} // >_<
        ngl word_to_num {{{100}}} // >_<
        ngl word_to_num {{{foo}}} // >_<
    "#,
    ));
    assert_eq!(output[0], "42", "word_to_num('42') should be 42");
    assert_eq!(output[1], "0", "word_to_num('0') should be 0");
    assert_eq!(output[2], "100", "word_to_num('100') should be 100");
    assert_eq!(output[3], "-1", "word_to_num('foo') should be -1");
}

#[test]
fn test_os_cli_compiler_version() {
    let output = run_ok(&with_compiler(
        r#"
        ngl compiler_version // >_<
    "#,
    ));
    assert_eq!(
        output.last().unwrap(),
        "HR-Lang Compiler v0.1.0",
        "Version should match"
    );
}

// ═══════════════════════════════════════════════════════════════
//  Test: complex program analysis
// ═══════════════════════════════════════════════════════════════

#[test]
fn test_compiler_analyze_complex_program() {
    let output = run_ok(&with_compiler(
        r#"
        jk CompileResult result ~> compile_and_analyze {{{cook factorial jk n 10 doomscroll n vibe n cooked ngl result}}} // >_<
        ngl result's token_count >_<
        ngl result's keyword_count >_<
        ngl result's ident_count >_<
    "#,
    ));
    assert_eq!(output[0], "12", "Expected 12 tokens");
    assert_eq!(
        output[1], "6",
        "Expected 6 keywords (cook, jk, doomscroll, vibe, cooked, ngl)"
    );
    assert_eq!(
        output[2], "5",
        "Expected 5 identifiers (factorial, n, n, n, result)"
    );
}

#[test]
fn test_compiler_analyze_empty_program() {
    let output = run_ok(&with_compiler(
        r#"
        jk CompileResult result ~> compile_and_analyze {{}} // >_<
        ngl result's token_count >_<
        ngl result's ok >_<
    "#,
    ));
    assert_eq!(output[0], "0", "Empty program should have 0 tokens");
    assert_eq!(output[1], "nah", "Empty program should have ok=nah");
}
