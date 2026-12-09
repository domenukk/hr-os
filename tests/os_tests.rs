//! OS tests — verify HR-Lang boot/src/*.hr logic through the interpreter.
//!
//! Many boot files use bare-metal memory ops (1337/67) and FFI that aren't
//! available in the interpreter. We inline the relevant constants and pure
//! logic functions to test them in isolation.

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

fn run_expect_err(source: &str) -> String {
    match run_program(source) {
        Ok(output) => panic!(
            "Expected program to fail, but it succeeded with output: {output:?}\n\nSource:\n{source}"
        ),
        Err(e) => e,
    }
}

/// Shared preamble: inlines constants from boot/src/constants.hr that are
/// needed by the pure-logic tests (no hardware/memory ops).
const CONSTANTS_PREAMBLE: &str = r#"
    ~//~ Scancodes
    og d-_-b SC_ESC   ~> 1 >_<
    og d-_-b SC_1     ~> 2 >_<
    og d-_-b SC_2     ~> 3 >_<
    og d-_-b SC_3     ~> 4 >_<
    og d-_-b SC_4     ~> 5 >_<
    og d-_-b SC_5     ~> 6 >_<
    og d-_-b SC_6     ~> 7 >_<
    og d-_-b SC_7     ~> 8 >_<
    og d-_-b SC_8     ~> 9 >_<
    og d-_-b SC_9     ~> 10 >_<
    og d-_-b SC_0     ~> 11 >_<
    og d-_-b SC_MINUS ~> 12 >_<
    og d-_-b SC_EQUAL ~> 13 >_<
    og d-_-b SC_BKSP  ~> 14 >_<
    og d-_-b SC_Q     ~> 16 >_<
    og d-_-b SC_W     ~> 17 >_<
    og d-_-b SC_E     ~> 18 >_<
    og d-_-b SC_R     ~> 19 >_<
    og d-_-b SC_ENTER ~> 28 >_<
    og d-_-b SC_A     ~> 30 >_<
    og d-_-b SC_S     ~> 31 >_<
    og d-_-b SC_D     ~> 32 >_<
    og d-_-b SC_H     ~> 35 >_<
    og d-_-b SC_SPACE ~> 57 >_<
    og d-_-b SC_UP    ~> 72 >_<
    og d-_-b SC_LEFT  ~> 75 >_<
    og d-_-b SC_RIGHT ~> 77 >_<
    og d-_-b SC_DOWN  ~> 80 >_<

    ~//~ Direction constants
    og d-_-b DIR_UP    ~> 0 >_<
    og d-_-b DIR_DOWN  ~> 1 >_<
    og d-_-b DIR_LEFT  ~> 2 >_<
    og d-_-b DIR_RIGHT ~> 3 >_<

    ~//~ Operator constants
    og d-_-b OP_NONE ~> 0 >_<
    og d-_-b OP_ADD  ~> 1 >_<
    og d-_-b OP_SUB  ~> 2 >_<
    og d-_-b OP_MUL  ~> 3 >_<
    og d-_-b OP_DIV  ~> 4 >_<

    ~//~ App IDs
    og d-_-b APP_SHELL   ~> 0 >_<
    og d-_-b APP_SNAKE   ~> 1 >_<
    og d-_-b APP_CALC    ~> 2 >_<
    og d-_-b APP_EDITOR  ~> 3 >_<
    og d-_-b APP_SYSINFO ~> 4 >_<

    ~//~ VGA
    og d-_-b VGA_BASE    ~> 753664 >_<
    og d-_-b VGA_WIDTH   ~> 80 >_<
    og d-_-b VGA_HEIGHT  ~> 25 >_<
    og d-_-b VGA_SIZE    ~> 4000 >_<

    ~//~ Colors
    og d-_-b COLOR_WHITE     ~> 15 >_<
    og d-_-b COLOR_GREEN     ~> 10 >_<
    og d-_-b COLOR_RED       ~> 12 >_<
    og d-_-b COLOR_YELLOW    ~> 14 >_<
    og d-_-b COLOR_CYAN      ~> 11 >_<
    og d-_-b COLOR_DARK_GRAY ~> 8 >_<
    og d-_-b COLOR_BG_BLUE   ~> 16 >_<

    ~//~ Serial port
    og d-_-b COM1_DATA ~> 1016 >_<
    og d-_-b COM1_IER  ~> 1017 >_<
    og d-_-b COM1_FIFO ~> 1018 >_<
    og d-_-b COM1_LCR  ~> 1019 >_<
    og d-_-b COM1_MCR  ~> 1020 >_<
    og d-_-b COM1_LSR  ~> 1021 >_<

    ~//~ PS/2 keyboard
    og d-_-b KB_DATA   ~> 96 >_<
    og d-_-b KB_STATUS ~> 100 >_<

    ~//~ Game tuning
    og d-_-b PLAY_X    ~> 1 >_<
    og d-_-b PLAY_Y    ~> 2 >_<
    og d-_-b PLAY_W    ~> 78 >_<
    og d-_-b PLAY_H    ~> 21 >_<
    og d-_-b MAX_SNAKE ~> 400 >_<

    ~//~ Memory regions
    og d-_-b MEM_SNAKE_X    ~> 2097152 >_<
    og d-_-b MEM_SNAKE_Y    ~> 2097552 >_<
    og d-_-b MEM_RNG_STATE  ~> 2101248 >_<
    og d-_-b MEM_EDITOR_BUF ~> 2109440 >_<
    og d-_-b MAX_EDITOR_LEN ~> 2000 >_<
    og d-_-b MEM_CMD_BUF    ~> 2105344 >_<
    og d-_-b MAX_CMD_LEN    ~> 64 >_<
    og d-_-b SHELL_PROMPT_Y ~> 24 >_<
    og d-_-b SC_TAB       ~> 15 >_<
    og d-_-b SC_BACKSPACE ~> 14 >_<
    og d-_-b SC_LCTRL     ~> 29 >_<
"#;

// ══════════════════════════════════════════════════════════════════
// 1. Constants validation — uniqueness and correctness
// ══════════════════════════════════════════════════════════════════

#[test]
fn test_constants_parse_and_load() {
    // Verify all constants from constants.hr parse and evaluate without errors
    let out = run_ok(&format!("{CONSTANTS_PREAMBLE}\nngl {{{{loaded}}}} >_<"));
    assert_eq!(out, vec!["loaded"]);
}

#[test]
fn test_app_constants_unique() {
    let src = format!(
        "{CONSTANTS_PREAMBLE}\n        jk apps ~> [APP_SHELL, APP_SNAKE, APP_CALC, APP_EDITOR, APP_SYSINFO] >_<\n        ~//~ Check all values are distinct\n        jk d-_-b ok ~> love >_<\n        grind i <-- 0..5 {{uwu}}\n            grind j <-- (i +_+ 1)..5 {{uwu}}\n                vibe apps@i =_= apps@j {{uwu}}\n                    ok ~> nah >_<\n                {{owo}}\n            {{owo}}\n        {{owo}}\n        ngl ok >_<\n        ~//~ Check specific values\n        ngl APP_SHELL >_<\n        ngl APP_SNAKE >_<\n        ngl APP_CALC >_<\n        ngl APP_EDITOR >_<\n        ngl APP_SYSINFO >_<\n        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "love", "APP_* constants must be unique");
    assert_eq!(out[1], "0");
    assert_eq!(out[2], "1");
    assert_eq!(out[3], "2");
    assert_eq!(out[4], "3");
    assert_eq!(out[5], "4");
}

#[test]
fn test_op_constants_unique() {
    let src = format!(
        "{CONSTANTS_PREAMBLE}\n        jk ops ~> [OP_NONE, OP_ADD, OP_SUB, OP_MUL, OP_DIV] >_<\n        jk d-_-b ok ~> love >_<\n        grind i <-- 0..5 {{uwu}}\n            grind j <-- (i +_+ 1)..5 {{uwu}}\n                vibe ops@i =_= ops@j {{uwu}}\n                    ok ~> nah >_<\n                {{owo}}\n            {{owo}}\n        {{owo}}\n        ngl ok >_<\n        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "love", "OP_* constants must be unique");
}

#[test]
fn test_direction_constants_unique() {
    let src = format!(
        "{CONSTANTS_PREAMBLE}\n        jk dirs ~> [DIR_UP, DIR_DOWN, DIR_LEFT, DIR_RIGHT] >_<\n        jk d-_-b ok ~> love >_<\n        grind i <-- 0..4 {{uwu}}\n            grind j <-- (i +_+ 1)..4 {{uwu}}\n                vibe dirs@i =_= dirs@j {{uwu}}\n                    ok ~> nah >_<\n                {{owo}}\n            {{owo}}\n        {{owo}}\n        ngl ok >_<\n        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "love", "DIR_* constants must be unique");
}

#[test]
fn test_scancode_constants_distinct() {
    let src = format!(
        "{CONSTANTS_PREAMBLE}\n        ~//~ Arrow keys must be distinct from each other\n        ngl SC_UP !_= SC_DOWN >_<\n        ngl SC_LEFT !_= SC_RIGHT >_<\n        ngl SC_UP !_= SC_LEFT >_<\n        ~//~ Digit keys must form a contiguous range\n        ngl SC_1 >_<\n        ngl SC_0 >_<\n        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "love");
    assert_eq!(out[1], "love");
    assert_eq!(out[2], "love");
    assert_eq!(out[3], "2", "SC_1 should be scancode 2");
    assert_eq!(out[4], "11", "SC_0 should be scancode 11");
}

#[test]
fn test_vga_constants_consistent() {
    let src = format!(
        "{CONSTANTS_PREAMBLE}\n        ~//~ VGA_SIZE should equal VGA_WIDTH * VGA_HEIGHT * 2\n        ngl VGA_SIZE =_= (VGA_WIDTH *_* VGA_HEIGHT *_* 2) >_<\n        ngl VGA_WIDTH >_<\n        ngl VGA_HEIGHT >_<\n        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "love", "VGA_SIZE must be WIDTH*HEIGHT*2");
    assert_eq!(out[1], "80");
    assert_eq!(out[2], "25");
}

#[test]
fn test_constants_are_immutable() {
    let src = format!(
        "{CONSTANTS_PREAMBLE}
        VGA_WIDTH ~> 100 >_<
        "
    );
    let err = run_expect_err(&src);
    assert!(
        err.contains("og")
            || err.contains("constant")
            || err.contains("stone")
            || err.contains("reassign")
            || err.contains("dry"),
        "Should reject reassignment of og constant, got: {err}"
    );
}

// ══════════════════════════════════════════════════════════════════
// 2. Calculator logic
// ══════════════════════════════════════════════════════════════════

/// Calculator preamble: inlines calc logic that doesn't depend on Canvas/display.
const CALC_PREAMBLE: &str = concat!(
    r#"
    drip Calculator {uwu}
        d-_-b current_val >_<
        d-_-b stored_val >_<
        d-_-b operator >_<
        d-_-b input_mode >_<
        d-_-b running >_<
    {owo}

    cook calc_create || ~> Calculator {uwu}
        cooked Calculator {|
            current_val: 0,
            stored_val: 0,
            operator: OP_NONE,
            input_mode: 0,
            running: 1
        |} >_<
    {owo}

    cook sc_to_digit |d-_-b sc| ~> d-_-b {uwu}
        vibe sc "#,
    "=_=",
    r#" SC_1 {uwu} cooked 1 >_< {owo}
        vibe sc "#,
    "=_=",
    r#" SC_2 {uwu} cooked 2 >_< {owo}
        vibe sc "#,
    "=_=",
    r#" SC_3 {uwu} cooked 3 >_< {owo}
        vibe sc "#,
    "=_=",
    r#" SC_4 {uwu} cooked 4 >_< {owo}
        vibe sc "#,
    "=_=",
    r#" SC_5 {uwu} cooked 5 >_< {owo}
        vibe sc "#,
    "=_=",
    r#" SC_6 {uwu} cooked 6 >_< {owo}
        vibe sc "#,
    "=_=",
    r#" SC_7 {uwu} cooked 7 >_< {owo}
        vibe sc "#,
    "=_=",
    r#" SC_8 {uwu} cooked 8 >_< {owo}
        vibe sc "#,
    "=_=",
    r#" SC_9 {uwu} cooked 9 >_< {owo}
        vibe sc "#,
    "=_=",
    r#" SC_0 {uwu} cooked 0 >_< {owo}
        cooked (0 -_- 1) >_<
    {owo}

    cook op_char |d-_-b op| ~> d-_-b {uwu}
        vibe op "#,
    "=_=",
    r#" OP_ADD {uwu} cooked 43 >_< {owo}
        vibe op "#,
    "=_=",
    r#" OP_SUB {uwu} cooked 45 >_< {owo}
        vibe op "#,
    "=_=",
    r#" OP_MUL {uwu} cooked 42 >_< {owo}
        vibe op "#,
    "=_=",
    r#" OP_DIV {uwu} cooked 47 >_< {owo}
        cooked 32 >_<
    {owo}

    lock_in Calculator {uwu}
        cook compute |me| ~> d-_-b {uwu}
            vibe my operator "#,
    "=_=",
    r#" OP_ADD {uwu}
                cooked my stored_val +_+ my current_val >_<
            {owo}
            vibe my operator "#,
    "=_=",
    r#" OP_SUB {uwu}
                cooked my stored_val -_- my current_val >_<
            {owo}
            vibe my operator "#,
    "=_=",
    r#" OP_MUL {uwu}
                cooked my stored_val *_* my current_val >_<
            {owo}
            vibe my operator "#,
    "=_=",
    r#" OP_DIV {uwu}
                vibe my current_val "#,
    "!_=",
    r#" 0 {uwu}
                    cooked my stored_val /_/ my current_val >_<
                {owo}
                cooked 0 >_<
            {owo}
            cooked 0 >_<
        {owo}

        cook set_op |me, d-_-b op| {uwu}
            vibe my operator "#,
    "!_=",
    r#" OP_NONE {uwu}
                my stored_val ~> my compute // >_<
            {owo} mid {uwu}
                my stored_val ~> my current_val >_<
            {owo}
            my operator ~> op >_<
            my current_val ~> 0 >_<
            my input_mode ~> 0 >_<
        {owo}
    {owo}
"#
);

#[test]
fn test_calc_create() {
    let src = format!(
        "{CONSTANTS_PREAMBLE}{CALC_PREAMBLE}
        jk Calculator c ~> calc_create // >_<
        ngl c's current_val >_<
        ngl c's stored_val >_<
        ngl c's operator >_<
        ngl c's running >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(out, vec!["0", "0", "0", "1"]);
}

#[test]
fn test_sc_to_digit_all_digits() {
    let src = format!(
        "{CONSTANTS_PREAMBLE}{CALC_PREAMBLE}
        ngl sc_to_digit SC_0 // >_<
        ngl sc_to_digit SC_1 // >_<
        ngl sc_to_digit SC_2 // >_<
        ngl sc_to_digit SC_3 // >_<
        ngl sc_to_digit SC_4 // >_<
        ngl sc_to_digit SC_5 // >_<
        ngl sc_to_digit SC_6 // >_<
        ngl sc_to_digit SC_7 // >_<
        ngl sc_to_digit SC_8 // >_<
        ngl sc_to_digit SC_9 // >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(out, vec!["0", "1", "2", "3", "4", "5", "6", "7", "8", "9"]);
}

#[test]
fn test_sc_to_digit_non_digit() {
    let src = format!(
        "{CONSTANTS_PREAMBLE}{CALC_PREAMBLE}
        ngl sc_to_digit SC_ESC // >_<
        ngl sc_to_digit SC_ENTER // >_<
        ngl sc_to_digit SC_SPACE // >_<
        ngl sc_to_digit SC_A // >_<
        "
    );
    let out = run_ok(&src);
    // Non-digit scancodes should return -1
    assert_eq!(out, vec!["-1", "-1", "-1", "-1"]);
}

#[test]
fn test_op_char_values() {
    let src = format!(
        "{CONSTANTS_PREAMBLE}{CALC_PREAMBLE}
        ngl op_char OP_ADD // >_<
        ngl op_char OP_SUB // >_<
        ngl op_char OP_MUL // >_<
        ngl op_char OP_DIV // >_<
        ngl op_char OP_NONE // >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "43", "OP_ADD -> '+' (ASCII 43)");
    assert_eq!(out[1], "45", "OP_SUB -> '-' (ASCII 45)");
    assert_eq!(out[2], "42", "OP_MUL -> '*' (ASCII 42)");
    assert_eq!(out[3], "47", "OP_DIV -> '/' (ASCII 47)");
    assert_eq!(out[4], "32", "OP_NONE -> ' ' (ASCII 32)");
}

#[test]
fn test_calc_compute_add() {
    let src = format!(
        "{CONSTANTS_PREAMBLE}{CALC_PREAMBLE}
        jk Calculator c ~> calc_create // >_<
        c's stored_val ~> 10 >_<
        c's current_val ~> 5 >_<
        c's operator ~> OP_ADD >_<
        ngl c's compute // >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(out, vec!["15"]);
}

#[test]
fn test_calc_compute_sub() {
    let src = format!(
        "{CONSTANTS_PREAMBLE}{CALC_PREAMBLE}
        jk Calculator c ~> calc_create // >_<
        c's stored_val ~> 20 >_<
        c's current_val ~> 8 >_<
        c's operator ~> OP_SUB >_<
        ngl c's compute // >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(out, vec!["12"]);
}

#[test]
fn test_calc_compute_mul() {
    let src = format!(
        "{CONSTANTS_PREAMBLE}{CALC_PREAMBLE}
        jk Calculator c ~> calc_create // >_<
        c's stored_val ~> 7 >_<
        c's current_val ~> 6 >_<
        c's operator ~> OP_MUL >_<
        ngl c's compute // >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(out, vec!["42"]);
}

#[test]
fn test_calc_compute_div() {
    let src = format!(
        "{CONSTANTS_PREAMBLE}{CALC_PREAMBLE}
        jk Calculator c ~> calc_create // >_<
        c's stored_val ~> 100 >_<
        c's current_val ~> 4 >_<
        c's operator ~> OP_DIV >_<
        ngl c's compute // >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(out, vec!["25"]);
}

#[test]
fn test_calc_compute_div_by_zero() {
    let src = format!(
        "{CONSTANTS_PREAMBLE}{CALC_PREAMBLE}
        jk Calculator c ~> calc_create // >_<
        c's stored_val ~> 42 >_<
        c's current_val ~> 0 >_<
        c's operator ~> OP_DIV >_<
        ngl c's compute // >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(out, vec!["0"], "Division by zero should return 0");
}

#[test]
fn test_calc_set_op_first_time() {
    let src = format!(
        "{CONSTANTS_PREAMBLE}{CALC_PREAMBLE}
        jk Calculator c ~> calc_create // >_<
        c's current_val ~> 42 >_<
        c's set_op OP_ADD // >_<
        ngl c's stored_val >_<
        ngl c's current_val >_<
        ngl c's operator >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "42", "First set_op copies current to stored");
    assert_eq!(out[1], "0", "set_op resets current to 0");
    assert_eq!(out[2], "1", "operator should be OP_ADD");
}

#[test]
fn test_calc_chained_operations() {
    // Simulate: 10 + 5 * 3 = (chain: 10+5=15, then 15*3=45)
    let src = format!(
        "{CONSTANTS_PREAMBLE}{CALC_PREAMBLE}
        jk Calculator c ~> calc_create // >_<
        c's current_val ~> 10 >_<
        c's set_op OP_ADD // >_<
        c's current_val ~> 5 >_<
        c's set_op OP_MUL // >_<
        ngl c's stored_val >_<
        c's current_val ~> 3 >_<
        ngl c's compute // >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "15", "10 + 5 = 15 (chained via set_op)");
    assert_eq!(out[1], "45", "15 * 3 = 45");
}

// ══════════════════════════════════════════════════════════════════
// 3. Keyboard logic — direction mapping and opposites
// ══════════════════════════════════════════════════════════════════

/// Keyboard direction functions inlined from keyboard.hr.
const KB_PREAMBLE: &str = concat!(
    r#"
    drip Keyboard {uwu}
        d-_-b data_port >_<
        d-_-b status_port >_<
    {owo}

    cook keyboard_create || ~> Keyboard {uwu}
        cooked Keyboard {| data_port: KB_DATA, status_port: KB_STATUS |} >_<
    {owo}

    lock_in Keyboard {uwu}
        cook to_direction |me, d-_-b sc| ~> d-_-b {uwu}
            vibe sc "#,
    "=_=",
    r#" SC_W   ||> sc "#,
    "=_=",
    r#" SC_UP    {uwu} cooked DIR_UP    >_< {owo}
            vibe sc "#,
    "=_=",
    r#" SC_S   ||> sc "#,
    "=_=",
    r#" SC_DOWN  {uwu} cooked DIR_DOWN  >_< {owo}
            vibe sc "#,
    "=_=",
    r#" SC_A   ||> sc "#,
    "=_=",
    r#" SC_LEFT  {uwu} cooked DIR_LEFT  >_< {owo}
            vibe sc "#,
    "=_=",
    r#" SC_D   ||> sc "#,
    "=_=",
    r#" SC_RIGHT {uwu} cooked DIR_RIGHT >_< {owo}
            cooked (0 -_- 1) >_<
        {owo}
    {owo}

    cook dir_opposite |d-_-b a, d-_-b b| ~> vibes {uwu}
        vibe a "#,
    "=_=",
    r#" DIR_UP    &&> b "#,
    "=_=",
    r#" DIR_DOWN  {uwu} cooked love >_< {owo}
        vibe a "#,
    "=_=",
    r#" DIR_DOWN  &&> b "#,
    "=_=",
    r#" DIR_UP    {uwu} cooked love >_< {owo}
        vibe a "#,
    "=_=",
    r#" DIR_LEFT  &&> b "#,
    "=_=",
    r#" DIR_RIGHT {uwu} cooked love >_< {owo}
        vibe a "#,
    "=_=",
    r#" DIR_RIGHT &&> b "#,
    "=_=",
    r#" DIR_LEFT  {uwu} cooked love >_< {owo}
        cooked nah >_<
    {owo}
"#
);

#[test]
fn test_keyboard_create() {
    let src = format!(
        "{CONSTANTS_PREAMBLE}{KB_PREAMBLE}
        jk Keyboard kb ~> keyboard_create // >_<
        ngl kb's data_port >_<
        ngl kb's status_port >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "96", "data_port should be KB_DATA (96)");
    assert_eq!(out[1], "100", "status_port should be KB_STATUS (100)");
}

#[test]
fn test_to_direction_wasd() {
    let src = format!(
        "{CONSTANTS_PREAMBLE}{KB_PREAMBLE}
        jk Keyboard kb ~> keyboard_create // >_<
        ngl kb's to_direction SC_W // >_<
        ngl kb's to_direction SC_S // >_<
        ngl kb's to_direction SC_A // >_<
        ngl kb's to_direction SC_D // >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "0", "W -> DIR_UP (0)");
    assert_eq!(out[1], "1", "S -> DIR_DOWN (1)");
    assert_eq!(out[2], "2", "A -> DIR_LEFT (2)");
    assert_eq!(out[3], "3", "D -> DIR_RIGHT (3)");
}

#[test]
fn test_to_direction_arrow_keys() {
    let src = format!(
        "{CONSTANTS_PREAMBLE}{KB_PREAMBLE}
        jk Keyboard kb ~> keyboard_create // >_<
        ngl kb's to_direction SC_UP // >_<
        ngl kb's to_direction SC_DOWN // >_<
        ngl kb's to_direction SC_LEFT // >_<
        ngl kb's to_direction SC_RIGHT // >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "0", "UP -> DIR_UP");
    assert_eq!(out[1], "1", "DOWN -> DIR_DOWN");
    assert_eq!(out[2], "2", "LEFT -> DIR_LEFT");
    assert_eq!(out[3], "3", "RIGHT -> DIR_RIGHT");
}

#[test]
fn test_to_direction_non_direction_key() {
    let src = format!(
        "{CONSTANTS_PREAMBLE}{KB_PREAMBLE}
        jk Keyboard kb ~> keyboard_create // >_<
        ngl kb's to_direction SC_ENTER // >_<
        ngl kb's to_direction SC_ESC // >_<
        ngl kb's to_direction SC_SPACE // >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "-1", "ENTER is not a direction");
    assert_eq!(out[1], "-1", "ESC is not a direction");
    assert_eq!(out[2], "-1", "SPACE is not a direction");
}

#[test]
fn test_dir_opposite_pairs() {
    let src = format!(
        "{CONSTANTS_PREAMBLE}{KB_PREAMBLE}
        ngl dir_opposite DIR_UP / DIR_DOWN // >_<
        ngl dir_opposite DIR_DOWN / DIR_UP // >_<
        ngl dir_opposite DIR_LEFT / DIR_RIGHT // >_<
        ngl dir_opposite DIR_RIGHT / DIR_LEFT // >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(out, vec!["love", "love", "love", "love"]);
}

#[test]
fn test_dir_opposite_non_opposite() {
    let src = format!(
        "{CONSTANTS_PREAMBLE}{KB_PREAMBLE}
        ngl dir_opposite DIR_UP / DIR_LEFT // >_<
        ngl dir_opposite DIR_UP / DIR_RIGHT // >_<
        ngl dir_opposite DIR_DOWN / DIR_LEFT // >_<
        ngl dir_opposite DIR_UP / DIR_UP // >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(out, vec!["nah", "nah", "nah", "nah"]);
}

// ══════════════════════════════════════════════════════════════════
// 4. Editor — scancode-to-ASCII mapping
// ══════════════════════════════════════════════════════════════════

const EDITOR_SC_TO_ASCII: &str = concat!(
    r#"
    cook sc_to_ascii |d-_-b sc| ~> d-_-b {uwu}
        vibe sc "#,
    "=_=",
    r#" SC_Q     {uwu} cooked 113 >_< {owo}
        vibe sc "#,
    "=_=",
    r#" SC_W     {uwu} cooked 119 >_< {owo}
        vibe sc "#,
    "=_=",
    r#" SC_E     {uwu} cooked 101 >_< {owo}
        vibe sc "#,
    "=_=",
    r#" SC_R     {uwu} cooked 114 >_< {owo}
        vibe sc "#,
    "=_=",
    r#" 20       {uwu} cooked 116 >_< {owo}
        vibe sc "#,
    "=_=",
    r#" 21       {uwu} cooked 121 >_< {owo}
        vibe sc "#,
    "=_=",
    r#" 22       {uwu} cooked 117 >_< {owo}
        vibe sc "#,
    "=_=",
    r#" 23       {uwu} cooked 105 >_< {owo}
        vibe sc "#,
    "=_=",
    r#" 24       {uwu} cooked 111 >_< {owo}
        vibe sc "#,
    "=_=",
    r#" 25       {uwu} cooked 112 >_< {owo}
        vibe sc "#,
    "=_=",
    r#" SC_A     {uwu} cooked 97  >_< {owo}
        vibe sc "#,
    "=_=",
    r#" SC_S     {uwu} cooked 115 >_< {owo}
        vibe sc "#,
    "=_=",
    r#" SC_D     {uwu} cooked 100 >_< {owo}
        vibe sc "#,
    "=_=",
    r#" 33       {uwu} cooked 102 >_< {owo}
        vibe sc "#,
    "=_=",
    r#" 34       {uwu} cooked 103 >_< {owo}
        vibe sc "#,
    "=_=",
    r#" SC_H     {uwu} cooked 104 >_< {owo}
        vibe sc "#,
    "=_=",
    r#" 36       {uwu} cooked 106 >_< {owo}
        vibe sc "#,
    "=_=",
    r#" 37       {uwu} cooked 107 >_< {owo}
        vibe sc "#,
    "=_=",
    r#" 38       {uwu} cooked 108 >_< {owo}
        vibe sc "#,
    "=_=",
    r#" 44       {uwu} cooked 122 >_< {owo}
        vibe sc "#,
    "=_=",
    r#" 45       {uwu} cooked 120 >_< {owo}
        vibe sc "#,
    "=_=",
    r#" 46       {uwu} cooked 99  >_< {owo}
        vibe sc "#,
    "=_=",
    r#" 47       {uwu} cooked 118 >_< {owo}
        vibe sc "#,
    "=_=",
    r#" 48       {uwu} cooked 98  >_< {owo}
        vibe sc "#,
    "=_=",
    r#" 49       {uwu} cooked 110 >_< {owo}
        vibe sc "#,
    "=_=",
    r#" 50       {uwu} cooked 109 >_< {owo}
        vibe sc "#,
    "=_=",
    r#" SC_SPACE {uwu} cooked 32  >_< {owo}
        vibe sc "#,
    "=_=",
    r#" SC_1     {uwu} cooked 49  >_< {owo}
        vibe sc "#,
    "=_=",
    r#" SC_2     {uwu} cooked 50  >_< {owo}
        vibe sc "#,
    "=_=",
    r#" SC_3     {uwu} cooked 51  >_< {owo}
        vibe sc "#,
    "=_=",
    r#" SC_4     {uwu} cooked 52  >_< {owo}
        vibe sc "#,
    "=_=",
    r#" SC_5     {uwu} cooked 53  >_< {owo}
        vibe sc "#,
    "=_=",
    r#" SC_6     {uwu} cooked 54  >_< {owo}
        vibe sc "#,
    "=_=",
    r#" SC_7     {uwu} cooked 55  >_< {owo}
        vibe sc "#,
    "=_=",
    r#" SC_8     {uwu} cooked 56  >_< {owo}
        vibe sc "#,
    "=_=",
    r#" SC_9     {uwu} cooked 57  >_< {owo}
        vibe sc "#,
    "=_=",
    r#" SC_0     {uwu} cooked 48  >_< {owo}
        vibe sc "#,
    "=_=",
    r#" SC_MINUS {uwu} cooked 45  >_< {owo}
        vibe sc "#,
    "=_=",
    r#" SC_EQUAL {uwu} cooked 61  >_< {owo}
        vibe sc "#,
    "=_=",
    r#" 39       {uwu} cooked 59  >_< {owo}
        vibe sc "#,
    "=_=",
    r#" 51       {uwu} cooked 44  >_< {owo}
        vibe sc "#,
    "=_=",
    r#" 52       {uwu} cooked 46  >_< {owo}
        vibe sc "#,
    "=_=",
    r#" 53       {uwu} cooked 47  >_< {owo}
        cooked (0 -_- 1) >_<
    {owo}
"#
);

#[test]
fn test_sc_to_ascii_letters() {
    let src = format!(
        "{CONSTANTS_PREAMBLE}{EDITOR_SC_TO_ASCII}
        ngl sc_to_ascii SC_Q // >_<
        ngl sc_to_ascii SC_W // >_<
        ngl sc_to_ascii SC_E // >_<
        ngl sc_to_ascii SC_R // >_<
        ngl sc_to_ascii SC_A // >_<
        ngl sc_to_ascii SC_S // >_<
        ngl sc_to_ascii SC_D // >_<
        ngl sc_to_ascii SC_H // >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "113", "Q -> 'q' (113)");
    assert_eq!(out[1], "119", "W -> 'w' (119)");
    assert_eq!(out[2], "101", "E -> 'e' (101)");
    assert_eq!(out[3], "114", "R -> 'r' (114)");
    assert_eq!(out[4], "97", "A -> 'a' (97)");
    assert_eq!(out[5], "115", "S -> 's' (115)");
    assert_eq!(out[6], "100", "D -> 'd' (100)");
    assert_eq!(out[7], "104", "H -> 'h' (104)");
}

#[test]
fn test_sc_to_ascii_digits() {
    let src = format!(
        "{CONSTANTS_PREAMBLE}{EDITOR_SC_TO_ASCII}
        ngl sc_to_ascii SC_1 // >_<
        ngl sc_to_ascii SC_5 // >_<
        ngl sc_to_ascii SC_0 // >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "49", "1 key -> '1' (49)");
    assert_eq!(out[1], "53", "5 key -> '5' (53)");
    assert_eq!(out[2], "48", "0 key -> '0' (48)");
}

#[test]
fn test_sc_to_ascii_special_keys() {
    let src = format!(
        "{CONSTANTS_PREAMBLE}{EDITOR_SC_TO_ASCII}
        ngl sc_to_ascii SC_SPACE // >_<
        ngl sc_to_ascii SC_MINUS // >_<
        ngl sc_to_ascii SC_EQUAL // >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "32", "SPACE -> ' ' (32)");
    assert_eq!(out[1], "45", "MINUS -> '-' (45)");
    assert_eq!(out[2], "61", "EQUAL -> '=' (61)");
}

#[test]
fn test_sc_to_ascii_unmapped() {
    let src = format!(
        "{CONSTANTS_PREAMBLE}{EDITOR_SC_TO_ASCII}
        ngl sc_to_ascii SC_ESC // >_<
        ngl sc_to_ascii SC_ENTER // >_<
        ngl sc_to_ascii SC_BKSP // >_<
        ngl sc_to_ascii 200 // >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(out, vec!["-1", "-1", "-1", "-1"], "Unmapped keys return -1");
}

// ══════════════════════════════════════════════════════════════════
// 5. Struct type declarations from constants.hr
// ══════════════════════════════════════════════════════════════════

#[test]
fn test_struct_position() {
    let src = format!(
        "{CONSTANTS_PREAMBLE}
        drip Position {{uwu}} d-_-b x >_< d-_-b y >_< {{owo}}
        jk Position p ~> Position {{| x: 10, y: 20 |}} >_<
        ngl p's x >_<
        ngl p's y >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(out, vec!["10", "20"]);
}

#[test]
fn test_struct_game_state() {
    let src = format!(
        "{CONSTANTS_PREAMBLE}\n        drip GameState {{uwu}}\n            d-_-b score >_<\n            d-_-b speed >_<\n            d-_-b food_x >_<\n            d-_-b food_y >_<\n            d-_-b game_over >_<\n        {{owo}}\n\n        cook game_state_create || ~> GameState {{uwu}}\n            cooked GameState {{| score: 0, speed: 2000000, food_x: 40, food_y: 6, game_over: 0 |}} >_<\n        {{owo}}\n\n        lock_in GameState {{uwu}}\n            cook on_eat |me| {{uwu}}\n                my score ~> my score +_+ 10 >_<\n                vibe my speed </3 300000 {{uwu}}\n                    my speed ~> my speed -_- my speed /_/ 10 >_<\n                {{owo}}\n            {{owo}}\n\n            cook reset |me| {{uwu}}\n                my score ~> 0 >_<\n                my speed ~> 2000000 >_<\n                my game_over ~> 0 >_<\n                my food_x ~> 40 >_<\n                my food_y ~> 6 >_<\n            {{owo}}\n        {{owo}}\n\n        jk GameState gs ~> game_state_create // >_<\n        ngl gs' score >_<\n        ngl gs' speed >_<\n\n        gs' on_eat // >_<\n        ngl gs' score >_<\n        ngl gs' speed >_<\n\n        gs' on_eat // >_<\n        gs' on_eat // >_<\n        ngl gs' score >_<\n\n        gs' reset // >_<\n        ngl gs' score >_<\n        ngl gs' speed >_<\n        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "0", "initial score");
    assert_eq!(out[1], "2000000", "initial speed");
    assert_eq!(out[2], "10", "score after first eat");
    assert_eq!(out[3], "1800000", "speed reduced by 10%");
    assert_eq!(out[4], "30", "score after 3 eats");
    assert_eq!(out[5], "0", "score after reset");
    assert_eq!(out[6], "2000000", "speed after reset");
}

// ══════════════════════════════════════════════════════════════════
// 6. HAL traits parse correctly
// ══════════════════════════════════════════════════════════════════

#[test]
fn test_hal_traits_parse() {
    // Verify the HAL trait declarations (kink) parse without error
    let src = format!(
        "{CONSTANTS_PREAMBLE}\n        aura Input {{uwu}}\n            cook poll_scancode |me| ~> d-_-b {{uwu}} {{owo}}\n            cook scancode_to_char |me, d-_-b sc| ~> d-_-b {{uwu}} {{owo}}\n        {{owo}}\n\n        aura HalTimer {{uwu}}\n            cook get_ticks |me| ~> d-_-b {{uwu}} {{owo}}\n        {{owo}}\n\n        aura Platform {{uwu}}\n            cook get_display |me| ~> d-_-b {{uwu}} {{owo}}\n            cook get_input |me| ~> d-_-b {{uwu}} {{owo}}\n        {{owo}}\n\n        ngl {{{{hal_ok}}}} >_<\n        "
    );
    let out = run_ok(&src);
    assert_eq!(out, vec!["hal_ok"]);
}

// ══════════════════════════════════════════════════════════════════
// 7. Canvas trait parses correctly
// ══════════════════════════════════════════════════════════════════

#[test]
fn test_canvas_trait_parse() {
    let src = r#"
        aura Canvas {uwu}
            cook putchar |me, d-_-b col, d-_-b row, d-_-b ch, d-_-b attr| {uwu} {owo}
            cook clear |me, d-_-b attr| {uwu} {owo}
            cook hline |me, d-_-b col, d-_-b row, d-_-b w, d-_-b ch, d-_-b attr| {uwu} {owo}
            cook print |me, d-_-b col, d-_-b row, $_$ msg, d-_-b attr| {uwu} {owo}
            cook print_num |me, d-_-b col, d-_-b row, d-_-b n, d-_-b attr| ~> d-_-b {uwu} {owo}
        {owo}
        ngl {{canvas_ok}} >_<
    "#;
    let out = run_ok(src);
    assert_eq!(out, vec!["canvas_ok"]);
}

// ══════════════════════════════════════════════════════════════════
// 8. Shell command matching logic (inlined without memory ops)
// ══════════════════════════════════════════════════════════════════

#[test]
fn test_shell_command_dispatch_logic() {
    // Test the dispatch logic pattern used by shell's execute_cmd
    let src = format!(
        "{CONSTANTS_PREAMBLE}\n        ~//~ Simulate command matching with string comparisons\n        cook dispatch |$_$ cmd| ~> d-_-b {{uwu}}\n            vibe cmd =_= {{{{help}}}} {{uwu}} cooked APP_SHELL >_< {{owo}}\n            vibe cmd =_= {{{{snake}}}} {{uwu}} cooked APP_SNAKE >_< {{owo}}\n            vibe cmd =_= {{{{calc}}}} {{uwu}} cooked APP_CALC >_< {{owo}}\n            vibe cmd =_= {{{{editor}}}} {{uwu}} cooked APP_EDITOR >_< {{owo}}\n            vibe cmd =_= {{{{sysinfo}}}} {{uwu}} cooked APP_SYSINFO >_< {{owo}}\n            cooked 0 -_- 1 >_<\n        {{owo}}\n\n        ngl dispatch {{{{help}}}} // >_<\n        ngl dispatch {{{{snake}}}} // >_<\n        ngl dispatch {{{{calc}}}} // >_<\n        ngl dispatch {{{{editor}}}} // >_<\n        ngl dispatch {{{{sysinfo}}}} // >_<\n        ngl dispatch {{{{unknown}}}} // >_<\n        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "0", "help -> APP_SHELL");
    assert_eq!(out[1], "1", "snake -> APP_SNAKE");
    assert_eq!(out[2], "2", "calc -> APP_CALC");
    assert_eq!(out[3], "3", "editor -> APP_EDITOR");
    assert_eq!(out[4], "4", "sysinfo -> APP_SYSINFO");
    assert_eq!(out[5], "-1", "unknown -> -1");
}

// ══════════════════════════════════════════════════════════════════
// 9. Snake game — direction and collision logic
// ══════════════════════════════════════════════════════════════════

#[test]
fn test_snake_wall_collision_logic() {
    // Test the wall collision boundary checks used by snake.hr
    let src = format!(
        "{CONSTANTS_PREAMBLE}\n        ~//~ Simulate wall collision check\n        cook hits_wall |d-_-b hx, d-_-b hy| ~> vibes {{uwu}}\n            vibe hx <=3 PLAY_X ||> hx <=/3 (PLAY_X +_+ PLAY_W -_- 1)\n                ||> hy <=3 PLAY_Y ||> hy <=/3 (PLAY_Y +_+ PLAY_H -_- 1) {{uwu}}\n                cooked love >_<\n            {{owo}}\n            cooked nah >_<\n        {{owo}}\n\n        ~//~ Inside playfield — no collision\n        ngl hits_wall 40 / 12 // >_<\n        ~//~ Left wall\n        ngl hits_wall PLAY_X / 12 // >_<\n        ~//~ Right wall\n        ngl hits_wall (PLAY_X +_+ PLAY_W -_- 1) / 12 // >_<\n        ~//~ Top wall\n        ngl hits_wall 40 / PLAY_Y // >_<\n        ~//~ Bottom wall\n        ngl hits_wall 40 / (PLAY_Y +_+ PLAY_H -_- 1) // >_<\n        ~//~ Just inside boundaries\n        ngl hits_wall (PLAY_X +_+ 1) / (PLAY_Y +_+ 1) // >_<\n        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "nah", "center is safe");
    assert_eq!(out[1], "love", "left wall collision");
    assert_eq!(out[2], "love", "right wall collision");
    assert_eq!(out[3], "love", "top wall collision");
    assert_eq!(out[4], "love", "bottom wall collision");
    assert_eq!(out[5], "nah", "just inside is safe");
}

#[test]
fn test_snake_speed_reduction() {
    // Verify the speed reduction formula from GameState.on_eat
    let src = format!(
        "{CONSTANTS_PREAMBLE}
        jk d-_-b speed ~> 2000000 >_<
        ~//~ Simulate 5 eat events
        grind _ <-- 0..5 {{uwu}}
            vibe speed </3 300000 {{uwu}}
                speed ~> speed -_- speed /_/ 10 >_<
            {{owo}}
        {{owo}}
        ngl speed >_<
        ~//~ Speed should always be positive
        ngl speed </3 0 >_<
        "
    );
    let out = run_ok(&src);
    let speed: i64 = out[0].parse().unwrap();
    assert!(speed > 0, "Speed must stay positive");
    assert!(speed < 2_000_000, "Speed should decrease");
    assert_eq!(out[1], "love", "Speed must be > 0");
}
