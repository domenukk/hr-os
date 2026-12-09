use super::*;

#[test]
fn test_modular_lexer() {
    let src = r#"
        tax compiler's lexer >_<
        
        jk $_$ code ~> {{{
            jk d-_-b x ~> 100 >_<
            vibe x =_= 100 {uwu}
                ngl {{hello world}} >_<
            {owo}
            ~//~ This is a comment
            x ~> x *_* 2 >_<
        }}} >_<

        jk [Token] tokens ~> tokenize code // >_<
        jk d-_-b i ~> 0 >_<
        jk d-_-b len ~> #tokens >_<
        doomscroll i <3 len {uwu}
            jk Token t ~> tokens@i >_<
            ngl t's kind >_<
            ngl t's lexeme >_<
            i ~> i +_+ 1 >_<
        {owo}
    "#;

    let out = run_program_large_stack(src).unwrap_or_else(|e| panic!("Program failed: {e}"));

    // Let's verify the printed token kinds and lexemes!
    // Expected token sequence:
    // 1. jk (Keyword) -> kind=5, lexeme="jk"
    // 2. d-_-b (TypeInt) -> kind=70, lexeme="d-_-b"
    // 3. x (Ident) -> kind=4, lexeme="x"
    // 4. ~> (Assign) -> kind=20, lexeme="~>"
    // 5. 100 (Int) -> kind=1, lexeme="100"
    // 6. >_< (Terminator) -> kind=65, lexeme=">_<"
    // 7. vibe (Keyword) -> kind=5, lexeme="vibe"
    // 8. x (Ident) -> kind=4, lexeme="x"
    // 9. =_= (Eq) -> kind=30, lexeme="=_="
    // 10. 100 (Int) -> kind=1, lexeme="100"
    // 11. {uwu} (BlockOpen) -> kind=60, lexeme="{uwu}"
    // 12. ngl (Keyword) -> kind=5, lexeme="ngl"
    // 13. hello world (Str) -> kind=2, lexeme="hello world"
    // 14. >_< (Terminator) -> kind=65, lexeme=">_<"
    // 15. {owo} (BlockClose) -> kind=61, lexeme="{owo}"
    // 16. x (Ident) -> kind=4, lexeme="x"
    // 17. ~> (Assign) -> kind=20, lexeme="~>"
    // 18. x (Ident) -> kind=4, lexeme="x"
    // 19. *_* (Mul) -> kind=12, lexeme="*_*"
    // 20. 2 (Int) -> kind=1, lexeme="2"
    // 21. >_< (Terminator) -> kind=65, lexeme=">_<"
    // 22. EOF -> kind=0, lexeme=""

    let expected = vec![
        "5",
        "jk",
        "70",
        "d-_-b",
        "4",
        "x",
        "20",
        "~>",
        "1",
        "100",
        "65",
        ">_<",
        "5",
        "vibe",
        "4",
        "x",
        "30",
        "=_=",
        "1",
        "100",
        "60",
        "{uwu}",
        "5",
        "ngl",
        "2",
        "hello world",
        "65",
        ">_<",
        "61",
        "{owo}",
        "4",
        "x",
        "20",
        "~>",
        "4",
        "x",
        "12",
        "*_*",
        "1",
        "2",
        "65",
        ">_<",
        "0",
        "",
    ];

    assert_eq!(out, expected);
}

#[test]
fn test_modular_parser() {
    let src = r#"
        tax compiler's ast >_<
        tax compiler's lexer >_<
        tax compiler's parser >_<
        
        jk $_$ code ~> {{{
            jk d-_-b x ~> 42 >_<
            vibe x =_= 42 {uwu}
                x ~> x +_+ 1 >_<
            {owo}
        }}} >_<

        jk [Token] tokens ~> tokenize code // >_<
        init_parser tokens // >_<
        jk [d-_-b] stmts ~> parse_program // >_<
        
        ngl #stmts >_<
        ngl #stmt_pool >_<
        ngl #expr_pool >_<
        
        jk AstStmt s0 ~> stmt_pool @ 0 >_<
        ngl s0's kind >_<
        ngl s0's name >_<
        ngl s0's type_name >_<
        ngl s0's expr_id >_<
        
        jk AstStmt s1 ~> stmt_pool @ 1 >_<
        ngl s1's kind >_<
        ngl s1's expr_id >_<
        ngl s1's cond_id >_<
        
        jk AstStmt s2 ~> stmt_pool @ 2 >_<
        ngl s2's kind >_<
        ngl s2's cond_id >_<
        ngl # s2's body >_<
        
        jk AstExpr e0 ~> expr_pool @ 0 >_<
        ngl e0's kind >_<
        ngl e0's int_val >_<
    "#;

    let out = run_program_large_stack(src).unwrap_or_else(|e| panic!("Program failed: {e}"));

    let expected = vec![
        "2", "3", "8", "1", "x", "d-_-b", "0", "2", "7", "4", "3", "3", "1", "1", "42",
    ];

    assert_eq!(out, expected);
}

#[test]
fn test_modular_ir() {
    let src = r#"
        tax compiler's ast >_<
        tax compiler's lexer >_<
        tax compiler's parser >_<
        tax compiler's ir >_<
        
        jk $_$ code ~> {{{
            jk d-_-b x ~> 42 >_<
            vibe x <3 100 {uwu}
                x ~> x +_+ 1 >_<
            {owo}
        }}} >_<

        jk [Token] tokens ~> tokenize code // >_<
        init_parser tokens // >_<
        jk [d-_-b] stmts ~> parse_program // >_<
        
        lower_program stmts // >_<
        
        ngl #ir_pool >_<
        ngl next_reg >_<
        ngl next_label >_<
        
        jk d-_-b i ~> 0 >_<
        jk d-_-b num_insts ~> #ir_pool >_<
        doomscroll i <3 num_insts {uwu}
            jk IrInst inst ~> ir_pool @ i >_<
            ngl inst's kind >_<
            ngl inst's dest >_<
            ngl inst's left >_<
            ngl inst's right >_<
            ngl inst's imm_val >_<
            ngl inst's name >_<
            i ~> i +_+ 1 >_<
        {owo}
    "#;

    let out = run_program_large_stack(src).unwrap_or_else(|e| panic!("Program failed: {e}"));

    let expected = vec![
        "13", "7", "2", // Inst 0: IR_CONST
        "1", "0", "-1", "-1", "42", "", // Inst 1: IR_STORE_VAR
        "3", "-1", "0", "-1", "0", "x", // Inst 2: IR_LOAD_VAR
        "2", "2", "-1", "-1", "0", "x", // Inst 3: IR_CONST
        "1", "3", "-1", "-1", "100", "", // Inst 4: IR_BINOP
        "4", "1", "2", "3", "32", "", // Inst 5: IR_JUMP_IF_ZERO
        "8", "-1", "1", "-1", "0", "L0", // Inst 6: IR_LOAD_VAR
        "2", "5", "-1", "-1", "0", "x", // Inst 7: IR_CONST
        "1", "6", "-1", "-1", "1", "", // Inst 8: IR_BINOP
        "4", "4", "5", "6", "10", "", // Inst 9: IR_STORE_VAR
        "3", "-1", "4", "-1", "0", "x", // Inst 10: IR_JUMP
        "7", "-1", "-1", "-1", "0", "L1", // Inst 11: IR_LABEL
        "6", "-1", "-1", "-1", "0", "L0", // Inst 12: IR_LABEL
        "6", "-1", "-1", "-1", "0", "L1",
    ];

    assert_eq!(out, expected);
}

#[test]
fn test_modular_codegen_aarch64() {
    let src = r#"
        tax compiler's ast >_<
        tax compiler's lexer >_<
        tax compiler's parser >_<
        tax compiler's ir >_<
        tax compiler's codegen_aarch64 >_<
        
        jk $_$ code ~> {{{
            cook my_func || {uwu}
                jk d-_-b x ~> 42 >_<
                cooked x >_<
            {owo}
        }}} >_<

        jk [Token] tokens ~> tokenize code // >_<
        init_parser tokens // >_<
        jk [d-_-b] stmts ~> parse_program // >_<
        
        lower_program stmts // >_<
        
        jk [d-_-b] bytes ~> codegen_aarch64 // >_<
        
        ngl #bytes >_<
        jk d-_-b i ~> 0 >_<
        jk d-_-b num_bytes ~> #bytes >_<
        doomscroll i <3 num_bytes {uwu}
            ngl bytes @ i >_<
            i ~> i +_+ 1 >_<
        {owo}
    "#;

    let out = run_program_large_stack(src).unwrap_or_else(|e| panic!("Program failed: {e}"));

    let expected = vec![
        "52", "253", "123", "191", "169", "253", "3", "0", "145", "255", "131", "0", "209", "75",
        "5", "128", "210", "235", "3", "0", "249", "235", "3", "64", "249", "235", "11", "0",
        "249", "235", "11", "64", "249", "235", "7", "0", "249", "224", "7", "64", "249", "191",
        "3", "0", "145", "253", "123", "193", "168", "192", "3", "95", "214",
    ];

    assert_eq!(out, expected);
}

#[test]
fn test_modular_codegen_x86() {
    let src = r#"
        tax compiler's ast >_<
        tax compiler's lexer >_<
        tax compiler's parser >_<
        tax compiler's ir >_<
        tax compiler's codegen_x86 >_<
        
        jk $_$ code ~> {{{
            cook my_func || {uwu}
                jk d-_-b x ~> 42 >_<
                cooked x >_<
            {owo}
        }}} >_<

        jk [Token] tokens ~> tokenize code // >_<
        init_parser tokens // >_<
        jk [d-_-b] stmts ~> parse_program // >_<
        
        lower_program stmts // >_<
        
        jk [d-_-b] bytes ~> codegen_x86 // >_<
        
        ngl #bytes >_<
        jk d-_-b i ~> 0 >_<
        jk d-_-b num_bytes ~> #bytes >_<
        doomscroll i <3 num_bytes {uwu}
            ngl bytes @ i >_<
            i ~> i +_+ 1 >_<
        {owo}
    "#;

    let out = run_program_large_stack(src).unwrap_or_else(|e| panic!("Program failed: {e}"));

    let expected = vec![
        "47", // #bytes
        // 1. Prologue: push rbp (55)
        "85", // mov rbp, rsp (48 89 E5)
        "72", "137", "229", // sub rsp, 32 (48 81 EC 20 00 00 00)
        "72", "129", "236", "32", "0", "0", "0",
        // 2. IR_CONST: mov rax, 42 (48 C7 C0 2A 00 00 00)
        "72", "199", "192", "42", "0", "0", "0", // mov [rbp - 8], rax (48 89 45 F8)
        "72", "137", "69", "248", // 3. IR_STORE_VAR: mov rax, [rbp - 8] (48 8B 45 F8)
        "72", "139", "69", "248", // mov [rbp - 24], rax (48 89 45 E8)
        "72", "137", "69", "232", // 4. IR_LOAD_VAR: mov rax, [rbp - 24] (48 8B 45 E8)
        "72", "139", "69", "232", // mov [rbp - 16], rax (48 89 45 F0)
        "72", "137", "69", "240", // 5. IR_RETURN: mov rax, [rbp - 16] (48 8B 45 F0)
        "72", "139", "69", "240", // mov rsp, rbp (48 89 EC)
        "72", "137", "236", // pop rbp (5D)
        "93",  // ret (C3)
        "195",
    ];

    assert_eq!(out, expected);
}

#[test]
fn test_modular_syscall_aarch64() {
    let src = r#"
        tax compiler's ast >_<
        tax compiler's lexer >_<
        tax compiler's parser >_<
        tax compiler's ir >_<
        tax compiler's codegen_aarch64 >_<
        
        jk $_$ code ~> {{{
            cook my_func || {uwu}
                jk d-_-b ret ~> syscall / 1 / 42 // >_<
                cooked ret >_<
            {owo}
        }}} >_<

        jk [Token] tokens ~> tokenize code // >_<
        init_parser tokens // >_<
        jk [d-_-b] stmts ~> parse_program // >_<
        
        lower_program stmts // >_<
        
        jk [d-_-b] bytes ~> codegen_aarch64 // >_<
        
        ngl #bytes >_<
        jk d-_-b i ~> 0 >_<
        jk d-_-b num_bytes ~> #bytes >_<
        doomscroll i <3 num_bytes {uwu}
            ngl bytes @ i >_<
            i ~> i +_+ 1 >_<
        {owo}
    "#;

    let out = run_program_large_stack(src).unwrap_or_else(|e| panic!("Program failed: {e}"));

    let expected = vec![
        "76", // #bytes
        "253", "123", "191", "169", "253", "3", "0", "145", "255", "195", "0", "209", "43", "0",
        "128", "210", "235", "7", "0", "249", "75", "5", "128", "210", "235", "11", "0", "249",
        "224", "11", "64", "249", "232", "7", "64", "249", "1", "0", "0", "212", "224", "3", "0",
        "249", "235", "3", "64", "249", "235", "19", "0", "249", "235", "19", "64", "249", "235",
        "15", "0", "249", "224", "15", "64", "249", "191", "3", "0", "145", "253", "123", "193",
        "168", "192", "3", "95", "214",
    ];

    assert_eq!(out, expected);
}

#[test]
fn test_modular_syscall_x86() {
    let src = r#"
        tax compiler's ast >_<
        tax compiler's lexer >_<
        tax compiler's parser >_<
        tax compiler's ir >_<
        tax compiler's codegen_x86 >_<
        
        jk $_$ code ~> {{{
            cook my_func || {uwu}
                jk d-_-b ret ~> syscall / 1 / 42 // >_<
                cooked ret >_<
            {owo}
        }}} >_<

        jk [Token] tokens ~> tokenize code // >_<
        init_parser tokens // >_<
        jk [d-_-b] stmts ~> parse_program // >_<
        
        lower_program stmts // >_<
        
        jk [d-_-b] bytes ~> codegen_x86 // >_<
        
        ngl #bytes >_<
        jk d-_-b i ~> 0 >_<
        jk d-_-b num_bytes ~> #bytes >_<
        doomscroll i <3 num_bytes {uwu}
            ngl bytes @ i >_<
            i ~> i +_+ 1 >_<
        {owo}
    "#;

    let out = run_program_large_stack(src).unwrap_or_else(|e| panic!("Program failed: {e}"));

    let expected = vec![
        "72", // #bytes
        "85", "72", "137", "229", "72", "129", "236", "48", "0", "0", "0", "72", "199", "192", "1",
        "0", "0", "0", "72", "137", "69", "240", "72", "199", "192", "42", "0", "0", "0", "72",
        "137", "69", "232", "72", "139", "125", "232", "72", "139", "69", "240", "15", "5", "72",
        "137", "69", "248", "72", "139", "69", "248", "72", "137", "69", "216", "72", "139", "69",
        "216", "72", "137", "69", "224", "72", "139", "69", "224", "72", "137", "236", "93", "195",
    ];

    assert_eq!(out, expected);
}

#[test]
fn test_hrexec_header_generation() {
    let src = r#"
        tax compiler's main >_<

        jk $_$ code ~> {{
            cook my_func || {uwu}
                cooked (70 -_- 1) >_<
            {owo}
        }} >_<

        jk [d-_-b] image ~> compile_program_to_bytes code / {{{x86_64}}} // >_<
        ngl #image >_<
        jk d-_-b i ~> 0 >_<
        jk d-_-b len ~> #image >_<
        doomscroll i <3 len {uwu}
            ngl image @ i >_<
            i ~> i +_+ 1 >_<
        {owo}
    "#;

    let out = run_program_large_stack(src).unwrap_or_else(|e| panic!("Program failed: {e}"));

    // We expect 47 bytes total (16 bytes header + 31 bytes optimized code)
    let expected = vec![
        "47", // total image size
        // HREXEC Header (16 bytes)
        "72", "82", "0", "0", // Magic "HR\0\0"
        "16", "0", "0", "0", // Entry point offset (16)
        "31", "0", "0", "0", // Code size (31)
        "0", "0", "0", "0", // Flags (0)
        // Raw machine code (31 bytes)
        "85", // push rbp
        "72", "137", "229", // mov rbp, rsp
        "72", "129", "236", "16", "0", "0", "0", // sub rsp, 16
        "72", "199", "192", "69", "0", "0", "0", // mov rax, 69 (constant folded)
        "72", "137", "69", "248", // mov [rbp - 8], rax
        "72", "139", "69", "248", // mov rax, [rbp - 8]
        "72", "137", "236", // mov rsp, rbp
        "93",  // pop rbp
        "195", // ret
    ];

    assert_eq!(out, expected);
}

#[test]
fn test_e2e_compile_and_run_x86_64() {
    let src = r#"
        tax compiler's main >_<

        jk $_$ code ~> {{
            cook my_func || {uwu}
                cooked (42 +_+ 27) >_<
            {owo}
        }} >_<

        jk [d-_-b] image ~> compile_program_to_bytes code / {{{x86_64}}} // >_<
        jk d-_-b i ~> 0 >_<
        jk d-_-b len ~> #image >_<
        doomscroll i <3 len {uwu}
            ngl image @ i >_<
            i ~> i +_+ 1 >_<
        {owo}
    "#;

    let out = run_program_large_stack(src).unwrap_or_else(|e| panic!("Program failed: {e}"));
    let bytes: Vec<u8> = out.iter().map(|s| s.parse::<u8>().unwrap()).collect();

    // Strip the 16-byte HREXEC header (since we are linking natively as ELF!)
    assert!(bytes.len() > 16, "Compiled image is too short!");
    let raw_code_bytes = &bytes[16..];

    // Write bytes to a temporary binary file
    let scratch = tempfile::tempdir().expect("create scratch dir");
    let dir = scratch.path();
    let bin_path = dir.join("e2e_x86.bin");
    std::fs::write(&bin_path, raw_code_bytes).unwrap();

    // Create an assembly wrapper
    let asm_path = dir.join("wrapper_e2e_x86.s");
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

    // Compile using host 'cc'
    let exec_path = dir.join("e2e_x86.exe");
    let compile_status = std::process::Command::new("cc")
        .arg("-no-pie")
        .arg(&asm_path)
        .arg("-o")
        .arg(&exec_path)
        .status()
        .expect("failed to run 'cc'");

    assert!(compile_status.success(), "E2E x86_64 compilation failed!");

    // Run the compiled executable
    let run_output = std::process::Command::new(&exec_path)
        .output()
        .expect("failed to run compiled executable");

    // The exit status should be 69 (42 + 27)
    let exit_code = run_output
        .status
        .code()
        .expect("compiled executable exited without status code");
    assert_eq!(
        exit_code, 69,
        "E2E x86_64 returned wrong value! Expected 69, got {exit_code}"
    );
}

#[test]
fn test_e2e_compile_and_run_aarch64() {
    // Check if cross-compiler and emulator are present
    let tools = ["aarch64-linux-gnu-gcc", "qemu-aarch64"];
    for t in &tools {
        if !std::process::Command::new("which")
            .arg(t)
            .status()
            .unwrap()
            .success()
        {
            println!("Skipping E2E aarch64 execution test: tool '{t}' is missing.");
            return;
        }
    }

    let src = r#"
        tax compiler's main >_<

        jk $_$ code ~> {{
            cook my_func || {uwu}
                cooked (42 +_+ 27) >_<
            {owo}
        }} >_<

        jk [d-_-b] image ~> compile_program_to_bytes code / {{{aarch64}}} // >_<
        jk d-_-b i ~> 0 >_<
        jk d-_-b len ~> #image >_<
        doomscroll i <3 len {uwu}
            ngl image @ i >_<
            i ~> i +_+ 1 >_<
        {owo}
    "#;

    let out = run_program_large_stack(src).unwrap_or_else(|e| panic!("Program failed: {e}"));
    let bytes: Vec<u8> = out.iter().map(|s| s.parse::<u8>().unwrap()).collect();

    // Strip the 16-byte HREXEC header
    assert!(bytes.len() > 16, "Compiled image is too short!");
    let raw_code_bytes = &bytes[16..];

    // Write bytes to a temporary binary file
    let scratch = tempfile::tempdir().expect("create scratch dir");
    let dir = scratch.path();
    let bin_path = dir.join("e2e_aarch.bin");
    std::fs::write(&bin_path, raw_code_bytes).unwrap();

    // Create an assembly wrapper
    let asm_path = dir.join("wrapper_e2e_aarch.s");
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
    let exec_path = dir.join("e2e_aarch.exe");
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
        "E2E AArch64 cross-compilation failed!"
    );

    // Run the compiled executable using QEMU user emulator
    let run_output = std::process::Command::new("qemu-aarch64")
        .arg(&exec_path)
        .output()
        .expect("failed to run compiled executable with qemu-aarch64");

    // The exit status should be 69 (42 + 27)
    let exit_code = run_output
        .status
        .code()
        .expect("compiled executable exited without status code");
    assert_eq!(
        exit_code, 69,
        "E2E AArch64 returned wrong value! Expected 69, got {exit_code}"
    );
}
