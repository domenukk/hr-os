//! Compiler parity tests: verify that the meta-interpreter (compiler.hr)
//! running inside the Rust interpreter produces correct results.
//!
//! compiler.hr is an HR-Lang program that implements a subset of the
//! HR-Lang language: tokenization, keyword/operator recognition, number
//! parsing, arithmetic evaluation, and program analysis.
//!
//! These tests load compiler.hr as a string prefix and append test
//! programs that exercise its functions, verifying the output matches
//! expected values.

use hr_lang::{
    interpreter::{env::Env, interpret_with_env},
    lexer::tokenize,
    parser::parse,
};

// ════════════════════════════════════════════════════════════════════
//  Compiler source (loaded once, prepended to each test program)
// ════════════════════════════════════════════════════════════════════

pub(crate) const COMPILER_HR: &str = include_str!("../boot/src/apps/compiler.hr");

/// Strip the last line of compiler.hr which calls `compiler_demo //`
/// so we can import the functions without running the demo.
pub(crate) fn compiler_source() -> String {
    COMPILER_HR
        .lines()
        .filter(|line| {
            let trimmed = line.trim();
            // Remove the top-level demo invocation
            trimmed != "compiler_demo // >_<"
        })
        .collect::<Vec<_>>()
        .join("\n")
}

// ════════════════════════════════════════════════════════════════════
//  Test helpers
// ════════════════════════════════════════════════════════════════════

/// Run an HR-Lang program (compiler.hr + test code) through the Rust
/// interpreter and return captured output lines.
pub(crate) fn run_program(source: &str) -> Result<Vec<String>, String> {
    let tokens = tokenize(source).map_err(|e| format!("Lexer error: {:?}", e))?;
    let program = parse(tokens).map_err(|e| format!("Parser error: {:?}", e))?;
    let mut env = Env::new();
    let base_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("boot/src/apps");
    env.set_module_search_path(base_dir);
    match interpret_with_env(&program, &mut env) {
        Ok(_) => Ok(env.get_output().to_vec()),
        Err(e) => {
            println!("--- Captured Output Before Crash ---");
            for line in env.get_output() {
                println!("{}", line);
            }
            println!("------------------------------------");
            Err(format!("Interpreter error: {:?}", e))
        }
    }
}

/// Like `run_program`, but spawns a thread with a 16 MB stack.
/// Use for tests that interpret the full compiler pipeline (compiler/main),
/// which is deeply recursive and overflows the default 8 MB test stack.
pub(crate) fn run_program_large_stack(source: &str) -> Result<Vec<String>, String> {
    let source = source.to_string();
    let handle = std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(move || run_program(&source))
        .expect("failed to spawn large-stack thread");
    handle.join().expect("large-stack thread panicked")
}

/// Build a complete test program: compiler.hr definitions + test source.
pub(crate) fn with_compiler(test_source: &str) -> String {
    format!("{}\n{}", compiler_source(), test_source)
}

/// Run test_source with compiler.hr prepended; panic on failure.
pub(crate) fn run_hr(test_source: &str) -> Vec<String> {
    let full = with_compiler(test_source);
    run_program(&full).unwrap_or_else(|e| panic!("Program failed: {e}"))
}

// ════════════════════════════════════════════════════════════════════
//  Compiled-path helper (gated behind `codegen` feature)
// ════════════════════════════════════════════════════════════════════

#[cfg(feature = "codegen")]
mod common;

/// Run test_source with compiler.hr prepended through the compiled
/// (JIT) path. Writes to a temp file, invokes `hr-lang run --jit <file>`,
/// captures stdout, and returns lines.
#[cfg(feature = "codegen")]
pub(crate) fn run_hr_compiled(test_source: &str) -> Vec<String> {
    use std::{io::Write, process::Command};

    let src = with_compiler(test_source);
    let mut tmp_file = tempfile::Builder::new()
        .prefix("hr_compiled_test_")
        .suffix(".hr")
        .tempfile()
        .expect("create temp file");
    tmp_file
        .write_all(src.as_bytes())
        .expect("failed to write temp .hr file");
    tmp_file.flush().expect("flush temp .hr file");
    let tmp_path = tmp_file.path().to_path_buf();

    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let bin_path = common::hr_binary();

    let output = Command::new(&bin_path)
        .args(["run", "--jit", tmp_path.to_str().unwrap()])
        .current_dir(manifest_dir)
        .output()
        .expect("failed to run hr-lang JIT compiler");

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        panic!("Compiled run failed: {stderr}");
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout.lines().map(|l| l.to_string()).collect()
}

// ════════════════════════════════════════════════════════════════════
//  1. is_keyword: each keyword returns love, non-keywords return nah
// ════════════════════════════════════════════════════════════════════

#[test]
pub(crate) fn test_is_keyword_og() {
    let out = run_hr("ngl is_keyword {{{og}}} // >_<");
    assert_eq!(out, vec!["love"]);
}

#[test]
pub(crate) fn test_is_keyword_jk() {
    let out = run_hr("ngl is_keyword {{{jk}}} // >_<");
    assert_eq!(out, vec!["love"]);
}

#[test]
pub(crate) fn test_is_keyword_ngl() {
    let out = run_hr("ngl is_keyword {{{ngl}}} // >_<");
    assert_eq!(out, vec!["love"]);
}

#[test]
pub(crate) fn test_is_keyword_vibe() {
    let out = run_hr("ngl is_keyword {{{vibe}}} // >_<");
    assert_eq!(out, vec!["love"]);
}

#[test]
pub(crate) fn test_is_keyword_vanilla() {
    let out = run_hr("ngl is_keyword {{{mid}}} // >_<");
    assert_eq!(out, vec!["love"]);
}

#[test]
pub(crate) fn test_is_keyword_brainrot() {
    let out = run_hr("ngl is_keyword {{{doomscroll}}} // >_<");
    assert_eq!(out, vec!["love"]);
}

#[test]
pub(crate) fn test_is_keyword_perform() {
    let out = run_hr("ngl is_keyword {{{cook}}} // >_<");
    assert_eq!(out, vec!["love"]);
}

#[test]
pub(crate) fn test_is_keyword_cooked() {
    let out = run_hr("ngl is_keyword {{{cooked}}} // >_<");
    assert_eq!(out, vec!["love"]);
}

#[test]
pub(crate) fn test_is_keyword_grind() {
    let out = run_hr("ngl is_keyword {{{grind}}} // >_<");
    assert_eq!(out, vec!["love"]);
}

#[test]
pub(crate) fn test_is_keyword_drip() {
    let out = run_hr("ngl is_keyword {{{drip}}} // >_<");
    assert_eq!(out, vec!["love"]);
}

#[test]
pub(crate) fn test_is_keyword_satisfy() {
    let out = run_hr("ngl is_keyword {{{lock_in}}} // >_<");
    assert_eq!(out, vec!["love"]);
}

#[test]
pub(crate) fn test_is_keyword_love() {
    let out = run_hr("ngl is_keyword {{{love}}} // >_<");
    assert_eq!(out, vec!["love"]);
}

#[test]
pub(crate) fn test_is_keyword_nah() {
    let out = run_hr("ngl is_keyword {{{nah}}} // >_<");
    assert_eq!(out, vec!["love"]);
}

#[test]
pub(crate) fn test_is_keyword_non_keyword_hello() {
    let out = run_hr("ngl is_keyword {{{hello}}} // >_<");
    assert_eq!(out, vec!["nah"]);
}

#[test]
pub(crate) fn test_is_keyword_non_keyword_number() {
    let out = run_hr("ngl is_keyword {{{42}}} // >_<");
    assert_eq!(out, vec!["nah"]);
}

#[test]
pub(crate) fn test_is_keyword_non_keyword_operator() {
    let out = run_hr("ngl is_keyword {{{+_+}}} // >_<");
    assert_eq!(out, vec!["nah"]);
}

#[test]
pub(crate) fn test_is_keyword_case_sensitive() {
    let out = run_hr("ngl is_keyword {{{OG}}} // >_<");
    assert_eq!(out, vec!["nah"], "keywords are case-sensitive");
}

// ════════════════════════════════════════════════════════════════════
//  2. is_operator: test operators and non-operators
// ════════════════════════════════════════════════════════════════════

#[test]
pub(crate) fn test_is_operator_add() {
    let out = run_hr("ngl is_operator {{{+_+}}} // >_<");
    assert_eq!(out, vec!["love"]);
}

#[test]
pub(crate) fn test_is_operator_sub() {
    let out = run_hr("ngl is_operator {{{-_-}}} // >_<");
    assert_eq!(out, vec!["love"]);
}

#[test]
pub(crate) fn test_is_operator_mul() {
    let out = run_hr("ngl is_operator {{{*_*}}} // >_<");
    assert_eq!(out, vec!["love"]);
}

#[test]
pub(crate) fn test_is_operator_div() {
    let out = run_hr("ngl is_operator {{{/_/}}} // >_<");
    assert_eq!(out, vec!["love"]);
}

#[test]
pub(crate) fn test_is_operator_non_operator_plus() {
    let out = run_hr("ngl is_operator {{{+}}} // >_<");
    assert_eq!(out, vec!["nah"]);
}

#[test]
pub(crate) fn test_is_operator_non_operator_word() {
    let out = run_hr("ngl is_operator {{{add}}} // >_<");
    assert_eq!(out, vec!["nah"]);
}

#[test]
pub(crate) fn test_is_operator_non_operator_keyword() {
    let out = run_hr("ngl is_operator {{{og}}} // >_<");
    assert_eq!(out, vec!["nah"]);
}

// ════════════════════════════════════════════════════════════════════
//  3. word_to_num: known numbers and unknown returns -1
// ════════════════════════════════════════════════════════════════════

#[test]
pub(crate) fn test_word_to_num_known() {
    let cases = [
        ("0", "0"),
        ("1", "1"),
        ("2", "2"),
        ("3", "3"),
        ("4", "4"),
        ("5", "5"),
        ("6", "6"),
        ("7", "7"),
        ("8", "8"),
        ("9", "9"),
        ("10", "10"),
        ("20", "20"),
        ("30", "30"),
        ("42", "42"),
        ("50", "50"),
        ("100", "100"),
        ("255", "255"),
        ("1000", "1000"),
    ];
    for (word, expected) in &cases {
        let src = format!("ngl word_to_num {{{{{{{}}}}}}} // >_<", word);
        let out = run_hr(&src);
        assert_eq!(
            out,
            vec![*expected],
            "word_to_num({word}) should be {expected}"
        );
    }
}

#[test]
pub(crate) fn test_word_to_num_unknown_returns_neg1() {
    let unknowns = ["11", "99", "hello"];
    for word in &unknowns {
        let src = format!("ngl word_to_num {{{{{{{}}}}}}} // >_<", word);
        let out = run_hr(&src);
        assert_eq!(out, vec!["-1"], "word_to_num({word}) should be -1");
    }
}

// ════════════════════════════════════════════════════════════════════
//  4. classify_word: keyword→10, operator→3, number→1, ident→2
// ════════════════════════════════════════════════════════════════════

#[test]
pub(crate) fn test_classify_word_keyword() {
    let out = run_hr("jk Token t ~> classify_word {{{og}}} // >_<\nngl t's kind >_<");
    assert_eq!(out, vec!["10"], "keyword 'og' → TOK_KEYWORD(10)");
}

#[test]
pub(crate) fn test_classify_word_operator() {
    let out = run_hr("jk Token t ~> classify_word {{{+_+}}} // >_<\nngl t's kind >_<");
    assert_eq!(out, vec!["3"], "operator '+_+' → TOK_OP(3)");
}

#[test]
pub(crate) fn test_classify_word_integer() {
    let out = run_hr(
        "jk Token t ~> classify_word {{{42}}} // >_<\nngl t's kind >_<\nngl t's int_val >_<",
    );
    assert_eq!(out, vec!["1", "42"], "number '42' → TOK_INT(1), int_val=42");
}

#[test]
pub(crate) fn test_classify_word_identifier() {
    let out = run_hr("jk Token t ~> classify_word {{{myvar}}} // >_<\nngl t's kind >_<");
    assert_eq!(out, vec!["2"], "identifier 'myvar' → TOK_IDENT(2)");
}

#[test]
pub(crate) fn test_classify_word_identifier_preserves_str_val() {
    let out = run_hr(
        "jk Token t ~> classify_word {{{hello_world}}} // >_<\nngl t's kind >_<\nngl t's str_val >_<",
    );
    assert_eq!(out, vec!["2", "hello_world"]);
}

#[test]
pub(crate) fn test_classify_word_integer_zero() {
    let out =
        run_hr("jk Token t ~> classify_word {{{0}}} // >_<\nngl t's kind >_<\nngl t's int_val >_<");
    assert_eq!(out, vec!["1", "0"], "number '0' → TOK_INT(1), int_val=0");
}

// ════════════════════════════════════════════════════════════════════
//  5. eval_binop: all 4 ops, div-by-zero, edge cases
// ════════════════════════════════════════════════════════════════════

#[test]
pub(crate) fn test_eval_binop_add() {
    let out = run_hr("ngl eval_binop 10 / BINOP_ADD / 32 // >_<");
    assert_eq!(out, vec!["42"]);
}

#[test]
pub(crate) fn test_eval_binop_sub() {
    let out = run_hr("ngl eval_binop 100 / BINOP_SUB / 42 // >_<");
    assert_eq!(out, vec!["58"]);
}

#[test]
pub(crate) fn test_eval_binop_mul() {
    let out = run_hr("ngl eval_binop 6 / BINOP_MUL / 7 // >_<");
    assert_eq!(out, vec!["42"]);
}

#[test]
pub(crate) fn test_eval_binop_div() {
    let out = run_hr("ngl eval_binop 100 / BINOP_DIV / 4 // >_<");
    assert_eq!(out, vec!["25"]);
}

#[test]
pub(crate) fn test_eval_binop_div_by_zero() {
    let out = run_hr("ngl eval_binop 100 / BINOP_DIV / 0 // >_<");
    assert_eq!(out, vec!["0"], "div-by-zero returns 0");
}

#[test]
pub(crate) fn test_eval_binop_negative_result() {
    let out = run_hr("ngl eval_binop 10 / BINOP_SUB / 42 // >_<");
    assert_eq!(out, vec!["-32"]);
}

#[test]
pub(crate) fn test_eval_binop_mul_by_zero() {
    let out = run_hr("ngl eval_binop 42 / BINOP_MUL / 0 // >_<");
    assert_eq!(out, vec!["0"]);
}

#[test]
pub(crate) fn test_eval_binop_unknown_op() {
    let out = run_hr("ngl eval_binop 10 / 0 / 20 // >_<");
    assert_eq!(out, vec!["0"], "unknown op code returns 0");
}

#[test]
pub(crate) fn test_eval_binop_large_add() {
    let out = run_hr("ngl eval_binop 1000 / BINOP_ADD / 1000 // >_<");
    assert_eq!(out, vec!["2000"]);
}

#[test]
pub(crate) fn test_eval_binop_large_mul() {
    let out = run_hr("ngl eval_binop 100 / BINOP_MUL / 255 // >_<");
    assert_eq!(out, vec!["25500"]);
}

#[test]
pub(crate) fn test_eval_binop_self_div() {
    let out = run_hr("ngl eval_binop 42 / BINOP_DIV / 42 // >_<");
    assert_eq!(out, vec!["1"]);
}

#[test]
pub(crate) fn test_eval_binop_chained() {
    // (10 + 20) then (result * 3)
    let out = run_hr(
        "jk d-_-b step1 ~> eval_binop 10 / BINOP_ADD / 20 // >_<\n\
         jk d-_-b step2 ~> eval_binop step1 / BINOP_MUL / 3 // >_<\n\
         ngl step2 >_<",
    );
    assert_eq!(out, vec!["90"], "(10+20)*3 = 90");
}

// ════════════════════════════════════════════════════════════════════
//  6. interpret_expr: evaluate arithmetic expression strings
// ════════════════════════════════════════════════════════════════════

#[test]
pub(crate) fn test_interpret_expr_add() {
    let out = run_hr("ngl interpret_expr {{{10 +_+ 20}}} // >_<");
    assert_eq!(out, vec!["30"]);
}

#[test]
pub(crate) fn test_interpret_expr_mul() {
    let out = run_hr("ngl interpret_expr {{{7 *_* 6}}} // >_<");
    assert_eq!(out, vec!["42"]);
}

#[test]
pub(crate) fn test_interpret_expr_single_value() {
    let out = run_hr("ngl interpret_expr {{{42}}} // >_<");
    assert_eq!(out, vec!["42"]);
}

#[test]
pub(crate) fn test_interpret_expr_sub() {
    let out = run_hr("ngl interpret_expr {{{100 -_- 42}}} // >_<");
    assert_eq!(out, vec!["58"]);
}

#[test]
pub(crate) fn test_interpret_expr_div() {
    let out = run_hr("ngl interpret_expr {{{100 /_/ 5}}} // >_<");
    assert_eq!(out, vec!["20"]);
}

#[test]
pub(crate) fn test_interpret_expr_single_zero() {
    let out = run_hr("ngl interpret_expr {{{0}}} // >_<");
    assert_eq!(out, vec!["0"]);
}

#[test]
pub(crate) fn test_interpret_expr_div_by_zero() {
    let out = run_hr("ngl interpret_expr {{{42 /_/ 0}}} // >_<");
    assert_eq!(out, vec!["0"], "div-by-zero through interpret_expr");
}

// ════════════════════════════════════════════════════════════════════
//  7. compile_and_analyze: token counting
// ════════════════════════════════════════════════════════════════════

#[test]
pub(crate) fn test_compile_and_analyze_simple() {
    // "og answer 42 ngl answer" → 5 tokens: 2 kw, 2 ident, 1 int, 0 op
    let out = run_hr(
        "jk CompileResult r ~> compile_and_analyze {{{og answer 42 ngl answer}}} // >_<\n\
         ngl r's token_count >_<\n\
         ngl r's keyword_count >_<\n\
         ngl r's ident_count >_<\n\
         ngl r's int_count >_<\n\
         ngl r's op_count >_<\n\
         ngl r's ok >_<",
    );
    assert_eq!(out[0], "5", "token_count");
    assert_eq!(out[1], "2", "keyword_count (og, ngl)");
    assert_eq!(out[2], "2", "ident_count (answer, answer)");
    assert_eq!(out[3], "1", "int_count (42)");
    assert_eq!(out[4], "0", "op_count");
    assert_eq!(out[5], "love", "ok (non-empty)");
}

#[test]
pub(crate) fn test_compile_and_analyze_with_operators() {
    // "10 +_+ 20 -_- 5" → 5 tokens: 0 kw, 0 id, 3 int, 2 op
    let out = run_hr(
        "jk CompileResult r ~> compile_and_analyze {{{10 +_+ 20 -_- 5}}} // >_<\n\
         ngl r's token_count >_<\n\
         ngl r's keyword_count >_<\n\
         ngl r's ident_count >_<\n\
         ngl r's int_count >_<\n\
         ngl r's op_count >_<",
    );
    assert_eq!(out[0], "5", "token_count");
    assert_eq!(out[1], "0", "keyword_count");
    assert_eq!(out[2], "0", "ident_count");
    assert_eq!(out[3], "3", "int_count");
    assert_eq!(out[4], "2", "op_count");
}

#[test]
pub(crate) fn test_compile_and_analyze_complex() {
    // "cook factorial jk n 10 doomscroll n vibe n cooked ngl result"
    // → 12 tokens, 6 kw, 5 id, 1 int, 0 op
    let out = run_hr(
        "jk CompileResult r ~> compile_and_analyze \
         {{{cook factorial jk n 10 doomscroll n vibe n cooked ngl result}}} // >_<\n\
         ngl r's token_count >_<\n\
         ngl r's keyword_count >_<\n\
         ngl r's ident_count >_<\n\
         ngl r's int_count >_<\n\
         ngl r's op_count >_<",
    );
    assert_eq!(out[0], "12", "token_count");
    assert_eq!(out[1], "6", "keyword_count");
    assert_eq!(out[2], "5", "ident_count");
    assert_eq!(out[3], "1", "int_count");
    assert_eq!(out[4], "0", "op_count");
}

#[test]
pub(crate) fn test_compile_and_analyze_all_keywords() {
    let out = run_hr(
        "jk CompileResult r ~> compile_and_analyze \
         {{{og jk ngl vibe mid doomscroll cook cooked grind drip lock_in love nah}}} // >_<\n\
         ngl r's token_count >_<\n\
         ngl r's keyword_count >_<",
    );
    assert_eq!(out[0], "13", "token_count");
    assert_eq!(out[1], "13", "all 13 keywords recognized");
}

#[test]
pub(crate) fn test_compile_and_analyze_all_operators() {
    let out = run_hr(
        "jk CompileResult r ~> compile_and_analyze {{{+_+ -_- *_* /_/}}} // >_<\n\
         ngl r's token_count >_<\n\
         ngl r's op_count >_<",
    );
    assert_eq!(out[0], "4", "token_count");
    assert_eq!(out[1], "4", "all 4 operators");
}

#[test]
pub(crate) fn test_compile_and_analyze_identifiers_only() {
    let out = run_hr(
        "jk CompileResult r ~> compile_and_analyze {{{foo bar baz}}} // >_<\n\
         ngl r's token_count >_<\n\
         ngl r's ident_count >_<\n\
         ngl r's keyword_count >_<",
    );
    assert_eq!(out[0], "3", "token_count");
    assert_eq!(out[1], "3", "ident_count");
    assert_eq!(out[2], "0", "keyword_count");
}

#[test]
pub(crate) fn test_compile_and_analyze_single_token() {
    let out = run_hr(
        "jk CompileResult r ~> compile_and_analyze {{{42}}} // >_<\n\
         ngl r's token_count >_<\n\
         ngl r's int_count >_<",
    );
    assert_eq!(out[0], "1", "token_count");
    assert_eq!(out[1], "1", "int_count");
}

#[test]
pub(crate) fn test_compile_and_analyze_mixed() {
    // "og x 10 +_+ y" → og(kw), x(id), 10(int), +_+(op), y(id) = 5 tokens
    let out = run_hr(
        "jk CompileResult r ~> compile_and_analyze {{{og x 10 +_+ y}}} // >_<\n\
         ngl r's token_count >_<\n\
         ngl r's keyword_count >_<\n\
         ngl r's ident_count >_<\n\
         ngl r's int_count >_<\n\
         ngl r's op_count >_<",
    );
    assert_eq!(out[0], "5", "token_count");
    assert_eq!(out[1], "1", "keyword_count (og)");
    assert_eq!(out[2], "2", "ident_count (x, y)");
    assert_eq!(out[3], "1", "int_count (10)");
    assert_eq!(out[4], "1", "op_count (+_+)");
}

#[test]
pub(crate) fn test_compile_and_analyze_ok_field() {
    let out = run_hr(
        "jk CompileResult r ~> compile_and_analyze {{{og x}}} // >_<\n\
         ngl r's ok >_<",
    );
    assert_eq!(out, vec!["love"], "non-empty source → ok=love");
}

// ════════════════════════════════════════════════════════════════════
//  8. word_to_binop: operator words to binop constants
// ════════════════════════════════════════════════════════════════════

#[test]
pub(crate) fn test_word_to_binop_add() {
    let out = run_hr("ngl word_to_binop {{{+_+}}} // >_<");
    assert_eq!(out, vec!["1"], "+_+ → BINOP_ADD(1)");
}

#[test]
pub(crate) fn test_word_to_binop_sub() {
    let out = run_hr("ngl word_to_binop {{{-_-}}} // >_<");
    assert_eq!(out, vec!["2"], "-_- → BINOP_SUB(2)");
}

#[test]
pub(crate) fn test_word_to_binop_mul() {
    let out = run_hr("ngl word_to_binop {{{*_*}}} // >_<");
    assert_eq!(out, vec!["3"], "*_* → BINOP_MUL(3)");
}

#[test]
pub(crate) fn test_word_to_binop_div() {
    let out = run_hr("ngl word_to_binop {{{/_/}}} // >_<");
    assert_eq!(out, vec!["4"], "/_/ → BINOP_DIV(4)");
}

#[test]
pub(crate) fn test_word_to_binop_unknown() {
    let out = run_hr("ngl word_to_binop {{{unknown}}} // >_<");
    assert_eq!(out, vec!["0"], "unknown → 0");
}

// ════════════════════════════════════════════════════════════════════
//  9. compiler_demo full output
// ════════════════════════════════════════════════════════════════════

#[test]
pub(crate) fn test_compiler_demo_full_output() {
    let out = run_hr("compiler_demo // >_<");

    // Banner
    assert!(
        out.iter().any(|l| l.contains("HR-Lang Compiler")),
        "should output compiler version banner"
    );

    // Demo 2: 10 + 32 = 42
    assert!(out.iter().any(|i| i == "42"), "10+32=42");
    // Demo 2: 100 - 42 = 58
    assert!(out.iter().any(|i| i == "58"), "100-42=58");
    // Demo 2: 100 / 4 = 25
    assert!(out.iter().any(|i| i == "25"), "100/4=25");
    // Demo 3: 10 + 20 = 30
    assert!(out.iter().any(|i| i == "30"), "10+20=30");
    // Demo 5: 100 / 0 = 0
    assert!(out.iter().any(|i| i == "0"), "div-by-zero=0");

    // Completion
    assert!(
        out.iter().any(|l| l.contains("All demos completed")),
        "should output completion message"
    );
}

// ════════════════════════════════════════════════════════════════════
//  Additional: constants, token fields, version, source parsing
// ════════════════════════════════════════════════════════════════════

#[test]
pub(crate) fn test_token_type_constants() {
    let out = run_hr("ngl TOK_INT >_<\nngl TOK_IDENT >_<\nngl TOK_OP >_<\nngl TOK_KEYWORD >_<");
    assert_eq!(out, vec!["1", "2", "3", "10"]);
}

#[test]
pub(crate) fn test_binop_constants() {
    let out = run_hr("ngl BINOP_ADD >_<\nngl BINOP_SUB >_<\nngl BINOP_MUL >_<\nngl BINOP_DIV >_<");
    assert_eq!(out, vec!["1", "2", "3", "4"]);
}

#[test]
pub(crate) fn test_compiler_version() {
    let out = run_hr("ngl compiler_version // >_<");
    assert_eq!(out, vec!["HR-Lang Compiler v0.1.0"]);
}

#[test]
pub(crate) fn test_token_struct_fields_keyword() {
    let out = run_hr(
        "jk Token t ~> classify_word {{{cook}}} // >_<\n\
         ngl t's kind >_<\n\
         ngl t's int_val >_<\n\
         ngl t's str_val >_<",
    );
    assert_eq!(out[0], "10", "kind=TOK_KEYWORD");
    assert_eq!(out[1], "0", "int_val=0 for keywords");
    assert_eq!(out[2], "cook", "str_val preserves word");
}

#[test]
pub(crate) fn test_token_struct_fields_operator() {
    let out = run_hr(
        "jk Token t ~> classify_word {{{*_*}}} // >_<\n\
         ngl t's kind >_<\n\
         ngl t's int_val >_<\n\
         ngl t's str_val >_<",
    );
    assert_eq!(out[0], "3", "kind=TOK_OP");
    assert_eq!(out[1], "0", "int_val=0 for operators");
    assert_eq!(out[2], "*_*", "str_val preserves operator");
}

#[test]
pub(crate) fn test_token_struct_fields_integer() {
    let out = run_hr(
        "jk Token t ~> classify_word {{{100}}} // >_<\n\
         ngl t's kind >_<\n\
         ngl t's int_val >_<\n\
         ngl t's str_val >_<",
    );
    assert_eq!(out[0], "1", "kind=TOK_INT");
    assert_eq!(out[1], "100", "int_val=100");
    assert_eq!(out[2], "100", "str_val preserves '100'");
}

#[test]
pub(crate) fn test_compiler_source_parses() {
    let source = compiler_source();
    let tokens = tokenize(&source).expect("compiler.hr should tokenize");
    parse(tokens).expect("compiler.hr should parse");
}

#[test]
pub(crate) fn test_full_compiler_source_parses() {
    let tokens = tokenize(COMPILER_HR).expect("full compiler.hr should tokenize");
    parse(tokens).expect("full compiler.hr should parse");
}

// ════════════════════════════════════════════════════════════════════
//  Compiled-path (JIT) parity tests
//  Gated behind `#[cfg(feature = "codegen")]`
// ════════════════════════════════════════════════════════════════════

#[cfg(feature = "codegen")]
#[test]
pub(crate) fn test_compiled_eval_binop_add() {
    let out = run_hr_compiled("ngl eval_binop 10 / BINOP_ADD / 32 // >_<");
    assert!(
        out.iter().any(|i| i == "42"),
        "compiled: 10+32=42, got: {out:?}"
    );
}

#[cfg(feature = "codegen")]
#[test]
pub(crate) fn test_compiled_interpret_expr_mul() {
    let out = run_hr_compiled("ngl interpret_expr {{{7 *_* 6}}} // >_<");
    assert!(
        out.iter().any(|i| i == "42"),
        "compiled: 7*6=42, got: {out:?}"
    );
}

#[cfg(feature = "codegen")]
#[test]
pub(crate) fn test_compiled_is_keyword_og() {
    let out = run_hr_compiled("ngl is_keyword {{{og}}} // >_<");
    assert!(
        out.iter().any(|i| i == "love"),
        "compiled: is_keyword(og)=love, got: {out:?}"
    );
}

#[cfg(feature = "codegen")]
#[test]
pub(crate) fn test_compiled_word_to_num_42() {
    let out = run_hr_compiled("ngl word_to_num {{{42}}} // >_<");
    assert!(
        out.iter().any(|i| i == "42"),
        "compiled: word_to_num(42)=42, got: {out:?}"
    );
}

#[cfg(feature = "codegen")]
#[test]
pub(crate) fn test_compiled_compile_and_analyze() {
    let out = run_hr_compiled(
        "jk CompileResult r ~> compile_and_analyze {{{og answer 42 ngl answer}}} // >_<\n\
         ngl r's token_count >_<\n\
         ngl r's keyword_count >_<",
    );
    assert!(
        out.iter().any(|i| i == "5"),
        "compiled: token_count=5, got: {out:?}"
    );
    assert!(
        out.iter().any(|i| i == "2"),
        "compiled: keyword_count=2, got: {out:?}"
    );
}

// ════════════════════════════════════════════════════════════════════
//  Userspace compiled compiler backend tests (x86_64 and AArch64)
// ════════════════════════════════════════════════════════════════════

#[test]
pub(crate) fn test_compile_expr_to_bytes_add() {
    let src = r#"
        jk [d-_-b] bytes ~> compile_expr_to_bytes {{{10 +_+ 30}}} / {{{x86_64}}} // >_<
        jk d-_-b i ~> 0 >_<
        jk d-_-b len ~> #bytes >_<
        doomscroll i <3 len {uwu}
            ngl bytes@i >_<
            i ~> i +_+ 1 >_<
        {owo}
    "#;
    let out = run_hr(src);
    let bytes: Vec<u8> = out.iter().map(|s| s.parse::<u8>().unwrap()).collect();

    // Expected bytes for "10 + 30" returning via RET:
    // MOV rax, 10 -> 48 B8 0A 00 00 00 00 00 00 00
    // MOV rcx, 30 -> 48 B9 1E 00 00 00 00 00 00 00
    // ADD rax, rcx -> 48 01 C8
    // RET -> C3
    let expected = vec![
        0x48, 0xB8, 0x0A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // MOV rax, 10
        0x48, 0xB9, 0x1E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // MOV rcx, 30
        0x48, 0x01, 0xC8, // ADD rax, rcx
        0xC3, // RET
    ];
    assert_eq!(bytes, expected);
}

#[test]
pub(crate) fn test_execute_compiled_expr() {
    let src = r#"
        jk [d-_-b] bytes ~> compile_expr_to_bytes {{{10 +_+ 30}}} / {{{x86_64}}} // >_<
        jk d-_-b i ~> 0 >_<
        jk d-_-b len ~> #bytes >_<
        doomscroll i <3 len {uwu}
            ngl bytes@i >_<
            i ~> i +_+ 1 >_<
        {owo}
    "#;
    let out = run_hr(src);
    let bytes: Vec<u8> = out.iter().map(|s| s.parse::<u8>().unwrap()).collect();

    // Write bytes to a temporary binary file
    let scratch = tempfile::tempdir().expect("create scratch dir");
    let dir = scratch.path();
    let bin_path = dir.join("compiled_expr.bin");
    std::fs::write(&bin_path, &bytes).unwrap();

    // Create an assembly wrapper
    let asm_path = dir.join("wrapper.s");
    let asm_content = format!(
        ".global main\n\
         main:\n\
             call compiled_code\n\
             ret\n\
         compiled_code:\n\
             .incbin \"{}\"\n",
        bin_path.display()
    );
    std::fs::write(&asm_path, asm_content).unwrap();

    // Compile using host 'cc' or falling back to 'as' + 'ld'
    let exec_path = dir.join("compiled_expr.exe");

    let compile_status = std::process::Command::new("cc")
        .arg("-no-pie")
        .arg(&asm_path)
        .arg("-o")
        .arg(&exec_path)
        .status();

    let success = match compile_status {
        Ok(status) => status.success(),
        Err(cc_err) => {
            eprintln!("cc invocation failed ({cc_err}); falling back to as + ld");
            let o_path = dir.join("wrapper.o");
            let as_status = std::process::Command::new("as")
                .arg(&asm_path)
                .arg("-o")
                .arg(&o_path)
                .status()
                .expect("failed to run 'as'");
            if !as_status.success() {
                false
            } else {
                let ld_status = std::process::Command::new("ld")
                    .arg(&o_path)
                    .arg("-o")
                    .arg(&exec_path)
                    .status()
                    .expect("failed to run 'ld'");
                ld_status.success()
            }
        }
    };

    assert!(success, "Compilation of generated machine code failed!");

    // Run the compiled executable
    let run_output = std::process::Command::new(&exec_path)
        .output()
        .expect("failed to run compiled executable");

    // The exit status should be 40!
    let exit_code = run_output
        .status
        .code()
        .expect("compiled executable exited without status code");
    assert_eq!(
        exit_code, 40,
        "Compiled expression returned wrong value! Expected 40, got {exit_code}"
    );
}

#[test]
pub(crate) fn test_compile_expr_to_bytes_aarch64_add() {
    let src = r#"
        jk [d-_-b] bytes ~> compile_expr_to_bytes {{{10 +_+ 30}}} / {{{aarch64}}} // >_<
        jk d-_-b i ~> 0 >_<
        jk d-_-b len ~> #bytes >_<
        doomscroll i <3 len {uwu}
            ngl bytes@i >_<
            i ~> i +_+ 1 >_<
        {owo}
    "#;
    let out = run_hr(src);
    let bytes: Vec<u8> = out.iter().map(|s| s.parse::<u8>().unwrap()).collect();

    // Expected bytes for "10 + 30" returning via RET on AArch64:
    // mov x0, #10      -> d2800140 -> 40 01 80 d2
    // mov x1, #30      -> d28003c1 -> c1 03 80 d2
    // add x0, x0, x1   -> 8b010000 -> 00 00 01 8b
    // ret              -> d65f03c0 -> c0 03 5f d6
    let expected = vec![
        0x40, 0x01, 0x80, 0xD2, // mov x0, #10
        0xC1, 0x03, 0x80, 0xD2, // mov x1, #30
        0x00, 0x00, 0x01, 0x8B, // add x0, x0, x1
        0xC0, 0x03, 0x5F, 0xD6, // ret
    ];
    assert_eq!(bytes, expected);
}

#[test]
pub(crate) fn test_execute_compiled_expr_aarch64() {
    // Check if cross-assembler and emulator are present
    let tools = ["aarch64-linux-gnu-gcc", "qemu-aarch64"];
    for t in &tools {
        if !std::process::Command::new("which")
            .arg(t)
            .status()
            .unwrap()
            .success()
        {
            println!("Skipping aarch64 execution test: tool '{t}' is missing.");
            return;
        }
    }

    let src = r#"
        jk [d-_-b] bytes ~> compile_expr_to_bytes {{{10 +_+ 30}}} / {{{aarch64}}} // >_<
        jk d-_-b i ~> 0 >_<
        jk d-_-b len ~> #bytes >_<
        doomscroll i <3 len {uwu}
            ngl bytes@i >_<
            i ~> i +_+ 1 >_<
        {owo}
    "#;
    let out = run_hr(src);
    let bytes: Vec<u8> = out.iter().map(|s| s.parse::<u8>().unwrap()).collect();

    // Write bytes to a temporary binary file
    let scratch = tempfile::tempdir().expect("create scratch dir");
    let dir = scratch.path();
    let bin_path = dir.join("compiled_expr_aarch.bin");
    std::fs::write(&bin_path, &bytes).unwrap();

    // Create an assembly wrapper
    let asm_path = dir.join("wrapper_aarch.s");
    let asm_content = format!(
        ".global _start\n\
         _start:\n\
             bl compiled_code\n\
             mov x8, #93\n\
             svc #0\n\
         compiled_code:\n\
             .incbin \"{}\"\n",
        bin_path.display()
    );
    std::fs::write(&asm_path, asm_content).unwrap();

    // Cross-compile to a static AArch64 executable
    let exec_path = dir.join("compiled_expr_aarch.exe");
    let compile_status = std::process::Command::new("aarch64-linux-gnu-gcc")
        .arg("-nostdlib")
        .arg("-static")
        .arg(&asm_path)
        .arg("-o")
        .arg(&exec_path)
        .status()
        .expect("failed to run aarch64-linux-gnu-gcc");

    assert!(
        compile_status.success(),
        "AArch64 cross-compilation failed!"
    );

    // Run the compiled executable using QEMU user emulator
    let run_output = std::process::Command::new("qemu-aarch64")
        .arg(&exec_path)
        .output()
        .expect("failed to run compiled executable with qemu-aarch64");

    // The exit status should be 40!
    let exit_code = run_output
        .status
        .code()
        .expect("compiled executable exited without status code");
    assert_eq!(
        exit_code, 40,
        "Compiled AArch64 expression returned wrong value! Expected 40, got {exit_code}"
    );
}

#[path = "submodules/compiler_parity_tests_p2.rs"]
mod compiler_parity_tests_p2;
