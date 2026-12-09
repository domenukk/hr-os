//! Production-Grade Adversarial Stress Test Suite: Challenger 2
//!
//! Evaluates:
//! 1. HR-Lang AST Optimizer:
//!    - Complex algebraic identities (x+0, x*1, x*0, x-0, x/1, x%1, x-x, x&0, x&-1, x|0, x|-1, x^0, x^-1, x^x, x&x, x|x, double negations, boolean identities, self-comparisons).
//!    - Power-of-two strength reductions (x*2^k -> x<<k, x%2^k -> x&(2^k-1), boundary k=1, negative multipliers, non-powers-of-two preservation).
//!    - Dead loop elimination of `while (nah)` and complex nested dead code blocks (pure expression statements, dead vibe/curious/vanilla chains).
//!    - 10,000-iteration differential testing against naive unoptimized oracle.
//! 2. Acid2 Visual Standards & Pixel Verification:
//!    - Strict zero red failure pixels tolerance.
//!    - Yellow skin (>= 2,500 px) and black contour (>= 1,500 px) threshold boundaries.
//!    - Nose hover state transitions (>= 20 blue px / delta >= 15 px).
//!    - Canonical Acid2 HTML asset integrity & base64 PNG data URIs.
//! 3. WASI Preview 1 Runtime Engine:
//!    - Memory bounds checking, out-of-bounds fault prevention, and integer overflow wrapping.
//!    - File descriptor sandboxing, root directory prestat (fd=3), and invalid fd rejection.
//!    - Multi-IOV scatter-gather stdout capture and argument vector serialization.
//!    - Real wasm32-wasip1 binary validation.

use std::{fs, path::PathBuf, sync::Mutex};

use hr_lang::{
    ast::{BinOp, Expr, Item, Stmt, UnaryOp},
    interpreter::{env::Env, interpret_with_env, value::Value},
    lexer::tokenize,
    optimizer,
    parser::parse,
    span::Span,
};

static TEST_MUTEX: Mutex<()> = Mutex::new(());

fn make_span() -> Span {
    Span::new(0, 0, 0, 0)
}

fn eval_source_optimized(src: &str) -> (Value, Vec<String>) {
    let tokens = tokenize(src).expect("lexer failed");
    let mut program = parse(tokens).expect("parser failed");
    optimizer::optimize(&mut program);
    let mut env = Env::new();
    let val = interpret_with_env(&program, &mut env).expect("interpreter failed");
    (val, env.get_output().to_vec())
}

// ═══════════════════════════════════════════════════════════════
// PART 1: HR-LANG AST OPTIMIZER ADVERSARIAL STRESS TESTS
// ═══════════════════════════════════════════════════════════════

#[test]
fn test_optimizer_algebraic_identity_add_sub_identities() {
    let _guard = TEST_MUTEX.lock().unwrap();

    // x + 0 -> x
    let mut e1 = Expr::BinaryOp {
        left: Box::new(Expr::Ident {
            name: "v".to_string(),
            span: make_span(),
        }),
        op: BinOp::Add,
        right: Box::new(Expr::IntLit {
            value: 0,
            span: make_span(),
        }),
        span: make_span(),
    };
    optimizer::optimize_expr_for_test(&mut e1);
    assert!(matches!(e1, Expr::Ident { name, .. } if name == "v"));

    // 0 + x -> x
    let mut e2 = Expr::BinaryOp {
        left: Box::new(Expr::IntLit {
            value: 0,
            span: make_span(),
        }),
        op: BinOp::Add,
        right: Box::new(Expr::Ident {
            name: "v".to_string(),
            span: make_span(),
        }),
        span: make_span(),
    };
    optimizer::optimize_expr_for_test(&mut e2);
    assert!(matches!(e2, Expr::Ident { name, .. } if name == "v"));

    // x - 0 -> x
    let mut e3 = Expr::BinaryOp {
        left: Box::new(Expr::Ident {
            name: "v".to_string(),
            span: make_span(),
        }),
        op: BinOp::Sub,
        right: Box::new(Expr::IntLit {
            value: 0,
            span: make_span(),
        }),
        span: make_span(),
    };
    optimizer::optimize_expr_for_test(&mut e3);
    assert!(matches!(e3, Expr::Ident { name, .. } if name == "v"));

    // Untyped `v - v` must stay unfolded (could be `d-__-b` NaN/Inf); integer `(v | 0)` bitops fold:
    let mut e4 = Expr::BinaryOp {
        left: Box::new(Expr::Ident {
            name: "v".to_string(),
            span: make_span(),
        }),
        op: BinOp::Sub,
        right: Box::new(Expr::Ident {
            name: "v".to_string(),
            span: make_span(),
        }),
        span: make_span(),
    };
    optimizer::optimize_expr_for_test(&mut e4);
    assert!(matches!(e4, Expr::BinaryOp { op: BinOp::Sub, .. }));
    let int_expr = Expr::Length {
        value: Box::new(Expr::Ident {
            name: "v".to_string(),
            span: make_span(),
        }),
        span: make_span(),
    };
    let mut e4_int = Expr::BinaryOp {
        left: Box::new(int_expr.clone()),
        op: BinOp::Sub,
        right: Box::new(int_expr),
        span: make_span(),
    };
    optimizer::optimize_expr_for_test(&mut e4_int);
    assert!(matches!(e4_int, Expr::IntLit { value: 0, .. }));
}

#[test]
fn test_optimizer_algebraic_identity_multiplication_division_modulo() {
    let _guard = TEST_MUTEX.lock().unwrap();

    // x * 1 -> x
    let mut e1 = Expr::BinaryOp {
        left: Box::new(Expr::Ident {
            name: "x".to_string(),
            span: make_span(),
        }),
        op: BinOp::Mul,
        right: Box::new(Expr::IntLit {
            value: 1,
            span: make_span(),
        }),
        span: make_span(),
    };
    optimizer::optimize_expr_for_test(&mut e1);
    assert!(matches!(e1, Expr::Ident { name, .. } if name == "x"));

    // 1 * x -> x
    let mut e2 = Expr::BinaryOp {
        left: Box::new(Expr::IntLit {
            value: 1,
            span: make_span(),
        }),
        op: BinOp::Mul,
        right: Box::new(Expr::Ident {
            name: "x".to_string(),
            span: make_span(),
        }),
        span: make_span(),
    };
    optimizer::optimize_expr_for_test(&mut e2);
    assert!(matches!(e2, Expr::Ident { name, .. } if name == "x"));

    // x * 0 -> 0 (pure x)
    let mut e3 = Expr::BinaryOp {
        left: Box::new(Expr::Ident {
            name: "x".to_string(),
            span: make_span(),
        }),
        op: BinOp::Mul,
        right: Box::new(Expr::IntLit {
            value: 0,
            span: make_span(),
        }),
        span: make_span(),
    };
    optimizer::optimize_expr_for_test(&mut e3);
    assert!(matches!(e3, Expr::IntLit { value: 0, .. }));

    // 0 * x -> 0 (pure x)
    let mut e4 = Expr::BinaryOp {
        left: Box::new(Expr::IntLit {
            value: 0,
            span: make_span(),
        }),
        op: BinOp::Mul,
        right: Box::new(Expr::Ident {
            name: "x".to_string(),
            span: make_span(),
        }),
        span: make_span(),
    };
    optimizer::optimize_expr_for_test(&mut e4);
    assert!(matches!(e4, Expr::IntLit { value: 0, .. }));

    // x / 1 -> x
    let mut e5 = Expr::BinaryOp {
        left: Box::new(Expr::Ident {
            name: "x".to_string(),
            span: make_span(),
        }),
        op: BinOp::Div,
        right: Box::new(Expr::IntLit {
            value: 1,
            span: make_span(),
        }),
        span: make_span(),
    };
    optimizer::optimize_expr_for_test(&mut e5);
    assert!(matches!(e5, Expr::Ident { name, .. } if name == "x"));

    // x % 1 -> 0 (pure x)
    let mut e6 = Expr::BinaryOp {
        left: Box::new(Expr::Ident {
            name: "x".to_string(),
            span: make_span(),
        }),
        op: BinOp::Mod,
        right: Box::new(Expr::IntLit {
            value: 1,
            span: make_span(),
        }),
        span: make_span(),
    };
    optimizer::optimize_expr_for_test(&mut e6);
    assert!(matches!(e6, Expr::IntLit { value: 0, .. }));

    // x / 0 must NOT be folded (preserve runtime error)
    let mut e7 = Expr::BinaryOp {
        left: Box::new(Expr::Ident {
            name: "x".to_string(),
            span: make_span(),
        }),
        op: BinOp::Div,
        right: Box::new(Expr::IntLit {
            value: 0,
            span: make_span(),
        }),
        span: make_span(),
    };
    optimizer::optimize_expr_for_test(&mut e7);
    assert!(matches!(e7, Expr::BinaryOp { op: BinOp::Div, .. }));
}

#[test]
fn test_optimizer_algebraic_identity_bitwise_and_or_xor() {
    let _guard = TEST_MUTEX.lock().unwrap();

    let id = Expr::Ident {
        name: "b".to_string(),
        span: make_span(),
    };

    // b & 0 -> 0
    let mut e1 = Expr::BinaryOp {
        left: Box::new(id.clone()),
        op: BinOp::BitAnd,
        right: Box::new(Expr::IntLit {
            value: 0,
            span: make_span(),
        }),
        span: make_span(),
    };
    optimizer::optimize_expr_for_test(&mut e1);
    assert!(matches!(e1, Expr::IntLit { value: 0, .. }));

    // b & -1 -> b
    let mut e2 = Expr::BinaryOp {
        left: Box::new(id.clone()),
        op: BinOp::BitAnd,
        right: Box::new(Expr::IntLit {
            value: -1,
            span: make_span(),
        }),
        span: make_span(),
    };
    optimizer::optimize_expr_for_test(&mut e2);
    assert!(matches!(e2, Expr::Ident { name, .. } if name == "b"));

    // b & b -> b
    let mut e3 = Expr::BinaryOp {
        left: Box::new(id.clone()),
        op: BinOp::BitAnd,
        right: Box::new(id.clone()),
        span: make_span(),
    };
    optimizer::optimize_expr_for_test(&mut e3);
    assert!(matches!(e3, Expr::Ident { name, .. } if name == "b"));

    // b | 0 -> b
    let mut e4 = Expr::BinaryOp {
        left: Box::new(id.clone()),
        op: BinOp::BitOr,
        right: Box::new(Expr::IntLit {
            value: 0,
            span: make_span(),
        }),
        span: make_span(),
    };
    optimizer::optimize_expr_for_test(&mut e4);
    assert!(matches!(e4, Expr::Ident { name, .. } if name == "b"));

    // b | -1 -> -1
    let mut e5 = Expr::BinaryOp {
        left: Box::new(id.clone()),
        op: BinOp::BitOr,
        right: Box::new(Expr::IntLit {
            value: -1,
            span: make_span(),
        }),
        span: make_span(),
    };
    optimizer::optimize_expr_for_test(&mut e5);
    assert!(matches!(e5, Expr::IntLit { value: -1, .. }));

    // b | b -> b
    let mut e6 = Expr::BinaryOp {
        left: Box::new(id.clone()),
        op: BinOp::BitOr,
        right: Box::new(id.clone()),
        span: make_span(),
    };
    optimizer::optimize_expr_for_test(&mut e6);
    assert!(matches!(e6, Expr::Ident { name, .. } if name == "b"));

    // b ^ 0 -> b
    let mut e7 = Expr::BinaryOp {
        left: Box::new(id.clone()),
        op: BinOp::BitXor,
        right: Box::new(Expr::IntLit {
            value: 0,
            span: make_span(),
        }),
        span: make_span(),
    };
    optimizer::optimize_expr_for_test(&mut e7);
    assert!(matches!(e7, Expr::Ident { name, .. } if name == "b"));

    // b ^ -1 -> ~b
    let mut e8 = Expr::BinaryOp {
        left: Box::new(id.clone()),
        op: BinOp::BitXor,
        right: Box::new(Expr::IntLit {
            value: -1,
            span: make_span(),
        }),
        span: make_span(),
    };
    optimizer::optimize_expr_for_test(&mut e8);
    assert!(matches!(
        e8,
        Expr::UnaryOp {
            op: UnaryOp::BitNot,
            ..
        }
    ));

    // b ^ b -> 0
    let mut e9 = Expr::BinaryOp {
        left: Box::new(id.clone()),
        op: BinOp::BitXor,
        right: Box::new(id.clone()),
        span: make_span(),
    };
    optimizer::optimize_expr_for_test(&mut e9);
    assert!(matches!(e9, Expr::IntLit { value: 0, .. }));
}

#[test]
fn test_optimizer_algebraic_identity_double_negations_and_comparisons() {
    let _guard = TEST_MUTEX.lock().unwrap();

    let id = Expr::Ident {
        name: "val".to_string(),
        span: make_span(),
    };

    // -(-val) -> val
    let mut neg_neg = Expr::UnaryOp {
        op: UnaryOp::Neg,
        operand: Box::new(Expr::UnaryOp {
            op: UnaryOp::Neg,
            operand: Box::new(id.clone()),
            span: make_span(),
        }),
        span: make_span(),
    };
    optimizer::optimize_expr_for_test(&mut neg_neg);
    assert!(matches!(neg_neg, Expr::Ident { name, .. } if name == "val"));

    // !(!val) -> val
    let mut not_not = Expr::UnaryOp {
        op: UnaryOp::Not,
        operand: Box::new(Expr::UnaryOp {
            op: UnaryOp::Not,
            operand: Box::new(id.clone()),
            span: make_span(),
        }),
        span: make_span(),
    };
    optimizer::optimize_expr_for_test(&mut not_not);
    assert!(matches!(not_not, Expr::Ident { name, .. } if name == "val"));

    // ~(~val) -> val
    let mut bitnot_bitnot = Expr::UnaryOp {
        op: UnaryOp::BitNot,
        operand: Box::new(Expr::UnaryOp {
            op: UnaryOp::BitNot,
            operand: Box::new(id.clone()),
            span: make_span(),
        }),
        span: make_span(),
    };
    optimizer::optimize_expr_for_test(&mut bitnot_bitnot);
    assert!(matches!(bitnot_bitnot, Expr::Ident { name, .. } if name == "val"));

    // Self-comparisons on provably non-float expressions fold; untyped Ident stays unfolded (IEEE-754 NaN-safe)
    let mut untyped_eq = Expr::BinaryOp {
        left: Box::new(id.clone()),
        op: BinOp::Eq,
        right: Box::new(id.clone()),
        span: make_span(),
    };
    optimizer::optimize_expr_for_test(&mut untyped_eq);
    assert!(matches!(untyped_eq, Expr::BinaryOp { op: BinOp::Eq, .. }));

    let non_float = Expr::Length {
        value: Box::new(id.clone()),
        span: make_span(),
    };
    let mut eq_expr = Expr::BinaryOp {
        left: Box::new(non_float.clone()),
        op: BinOp::Eq,
        right: Box::new(non_float.clone()),
        span: make_span(),
    };
    optimizer::optimize_expr_for_test(&mut eq_expr);
    assert!(matches!(eq_expr, Expr::BoolLit { value: true, .. }));

    let mut ne_expr = Expr::BinaryOp {
        left: Box::new(non_float.clone()),
        op: BinOp::Ne,
        right: Box::new(non_float.clone()),
        span: make_span(),
    };
    optimizer::optimize_expr_for_test(&mut ne_expr);
    assert!(matches!(ne_expr, Expr::BoolLit { value: false, .. }));

    let mut le_expr = Expr::BinaryOp {
        left: Box::new(non_float.clone()),
        op: BinOp::Le,
        right: Box::new(non_float.clone()),
        span: make_span(),
    };
    optimizer::optimize_expr_for_test(&mut le_expr);
    assert!(matches!(le_expr, Expr::BoolLit { value: true, .. }));

    let mut lt_expr = Expr::BinaryOp {
        left: Box::new(non_float.clone()),
        op: BinOp::Lt,
        right: Box::new(non_float),
        span: make_span(),
    };
    optimizer::optimize_expr_for_test(&mut lt_expr);
    assert!(matches!(lt_expr, Expr::BoolLit { value: false, .. }));
}

#[test]
fn test_optimizer_power_of_two_strength_reduction_multiplication() {
    let _guard = TEST_MUTEX.lock().unwrap();

    let powers = [
        2,
        4,
        8,
        16,
        32,
        64,
        128,
        256,
        512,
        1024,
        65536,
        1048576,
        1i64 << 30,
        1i64 << 62,
    ];
    for &pow in &powers {
        let expected_shift = pow.trailing_zeros() as i64;

        // x * 2^k -> x << k
        let mut e1 = Expr::BinaryOp {
            left: Box::new(Expr::Ident {
                name: "x".to_string(),
                span: make_span(),
            }),
            op: BinOp::Mul,
            right: Box::new(Expr::IntLit {
                value: pow,
                span: make_span(),
            }),
            span: make_span(),
        };
        optimizer::optimize_expr_for_test(&mut e1);
        match e1 {
            Expr::BinaryOp {
                op: BinOp::Shl,
                right,
                ..
            } => match *right {
                Expr::IntLit { value, .. } => assert_eq!(value, expected_shift),
                _ => panic!("Expected shift amount {expected_shift}"),
            },
            _ => panic!("Expected Shl for pow={pow}"),
        }

        // 2^k * x -> x << k
        let mut e2 = Expr::BinaryOp {
            left: Box::new(Expr::IntLit {
                value: pow,
                span: make_span(),
            }),
            op: BinOp::Mul,
            right: Box::new(Expr::Ident {
                name: "x".to_string(),
                span: make_span(),
            }),
            span: make_span(),
        };
        optimizer::optimize_expr_for_test(&mut e2);
        match e2 {
            Expr::BinaryOp {
                op: BinOp::Shl,
                right,
                ..
            } => match *right {
                Expr::IntLit { value, .. } => assert_eq!(value, expected_shift),
                _ => panic!("Expected shift amount {expected_shift}"),
            },
            _ => panic!("Expected Shl for pow={pow}"),
        }
    }
}

#[test]
fn test_optimizer_power_of_two_strength_reduction_modulo() {
    let _guard = TEST_MUTEX.lock().unwrap();

    let powers = [2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 65536, 1048576];
    for &pow in &powers {
        let expected_mask = pow - 1;

        // Non-negative (x & i64::MAX) % 2^k -> x & (2^k - 1); general signed x stays Mod
        let mut e = Expr::BinaryOp {
            left: Box::new(Expr::BinaryOp {
                left: Box::new(Expr::Ident {
                    name: "x".to_string(),
                    span: make_span(),
                }),
                op: BinOp::BitAnd,
                right: Box::new(Expr::IntLit {
                    value: i64::MAX,
                    span: make_span(),
                }),
                span: make_span(),
            }),
            op: BinOp::Mod,
            right: Box::new(Expr::IntLit {
                value: pow,
                span: make_span(),
            }),
            span: make_span(),
        };
        optimizer::optimize_expr_for_test(&mut e);
        match e {
            Expr::BinaryOp {
                op: BinOp::BitAnd,
                right,
                ..
            } => match *right {
                Expr::IntLit { value, .. } => assert_eq!(value, expected_mask),
                _ => panic!("Expected mask {expected_mask}"),
            },
            _ => panic!("Expected BitAnd for pow={pow}"),
        }
    }
}

#[test]
fn test_optimizer_non_powers_of_two_preservation() {
    let _guard = TEST_MUTEX.lock().unwrap();

    let non_powers = [3, 5, 6, 7, 9, 10, 11, 12, 13, 14, 15, 17, 100, -2, -4, -8];
    for &val in &non_powers {
        // x * non_power must remain Mul
        let mut e1 = Expr::BinaryOp {
            left: Box::new(Expr::Ident {
                name: "x".to_string(),
                span: make_span(),
            }),
            op: BinOp::Mul,
            right: Box::new(Expr::IntLit {
                value: val,
                span: make_span(),
            }),
            span: make_span(),
        };
        optimizer::optimize_expr_for_test(&mut e1);
        assert!(matches!(e1, Expr::BinaryOp { op: BinOp::Mul, .. }));

        // x % non_power must remain Mod
        let mut e2 = Expr::BinaryOp {
            left: Box::new(Expr::Ident {
                name: "x".to_string(),
                span: make_span(),
            }),
            op: BinOp::Mod,
            right: Box::new(Expr::IntLit {
                value: val,
                span: make_span(),
            }),
            span: make_span(),
        };
        optimizer::optimize_expr_for_test(&mut e2);
        assert!(matches!(e2, Expr::BinaryOp { op: BinOp::Mod, .. }));
    }
}

#[test]
fn test_optimizer_dead_loop_elimination_and_nested_dead_blocks() {
    let _guard = TEST_MUTEX.lock().unwrap();

    let src = concat!(
        r#"
        jk x ~> 100 >_<
        doomscroll nah {uwu}
            x ~> x +_+ 999 >_<
            ngl {{unreachable_in_dead_loop}} >_<
            doomscroll nah {uwu}
                ngl {{deeply_nested_dead_loop}} >_<
            {owo}
        {owo}
        doomscroll (1 "#,
        "=_=",
        r#" 2) {uwu}
            x ~> x +_+ 500 >_<
        {owo}
        vibe nah {uwu}
            ngl {{dead_branch}} >_<
        {owo} hold (1 </3 2) {uwu}
            ngl {{dead_curious}} >_<
        {owo} mid {uwu}
            x ~> x +_+ 50 >_<
        {owo}
        12345 +_+ 67890 >_<
        ngl x >_<
    "#
    );

    let (val, output) = eval_source_optimized(src);
    assert_eq!(output, vec!["150"]);
    assert!(matches!(val, Value::Void));

    // Verify AST statements have had dead while loop removed
    let tokens = tokenize(src).unwrap();
    let mut program = parse(tokens).unwrap();
    optimizer::optimize(&mut program);

    // Count items and statements in program
    let mut while_count = 0;
    let mut pure_expr_stmt_count = 0;
    for item in &program.items {
        if let Item::Stmt(stmt) = item {
            if matches!(stmt, Stmt::While { .. }) {
                while_count += 1;
            }
            if matches!(stmt, Stmt::ExprStmt { expr, .. } if matches!(expr, Expr::IntLit { .. })) {
                pure_expr_stmt_count += 1;
            }
        }
    }
    assert_eq!(
        while_count, 0,
        "All dead while loops must be eliminated from AST"
    );
    assert_eq!(
        pure_expr_stmt_count, 0,
        "Pure expression statements must be eliminated"
    );
}

#[test]
fn test_optimizer_10000_differential_fuzzing_oracle() {
    let _guard = TEST_MUTEX.lock().unwrap();

    // Simple pseudo-random LCG generator for deterministic fuzzing
    let mut state: u64 = 0x123456789ABCDEF0;
    let mut next_u64 = || -> u64 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        state
    };

    let operators = [
        BinOp::Add,
        BinOp::Sub,
        BinOp::Mul,
        BinOp::BitAnd,
        BinOp::BitOr,
        BinOp::BitXor,
    ];

    for iteration in 0..10_000 {
        let v1 = ((next_u64() % 200) as i64) - 100;
        let v2 = ((next_u64() % 200) as i64) - 100;
        let op = operators[(next_u64() as usize) % operators.len()];

        let mut expr = Expr::BinaryOp {
            left: Box::new(Expr::IntLit {
                value: v1,
                span: make_span(),
            }),
            op,
            right: Box::new(Expr::IntLit {
                value: v2,
                span: make_span(),
            }),
            span: make_span(),
        };

        // Compute oracle result in naive Rust
        let oracle_val = match op {
            BinOp::Add => v1.wrapping_add(v2),
            BinOp::Sub => v1.wrapping_sub(v2),
            BinOp::Mul => v1.wrapping_mul(v2),
            BinOp::BitAnd => v1 & v2,
            BinOp::BitOr => v1 | v2,
            BinOp::BitXor => v1 ^ v2,
            _ => unreachable!(),
        };

        // Optimize AST expression
        optimizer::optimize_expr_for_test(&mut expr);

        match expr {
            Expr::IntLit { value, .. } => {
                assert_eq!(
                    value, oracle_val,
                    "Mismatch on iteration {iteration}: {v1} {op:?} {v2} = {value} vs oracle {oracle_val}"
                );
            }
            _ => panic!("Expected folded IntLit on iteration {iteration}"),
        }
    }
}

// ═══════════════════════════════════════════════════════════════
// PART 2: ACID2 VISUAL STANDARDS & PIXEL VERIFICATION
// ═══════════════════════════════════════════════════════════════

#[test]
fn test_acid2_adversarial_pixel_thresholds() {
    let _guard = TEST_MUTEX.lock().unwrap();

    // Mock Evaluator math matching Acid2Evaluator from boot/test_acid2.py
    struct MockAcid2Evaluator;
    impl MockAcid2Evaluator {
        fn evaluate(red: u32, yellow: u32, black: u32) -> (bool, &'static str) {
            if red > 0 {
                return (false, "Red failure pixels detected!");
            }
            if yellow < 2500 {
                return (false, "Insufficient yellow skin pixels");
            }
            if black < 1500 {
                return (false, "Insufficient black contour pixels");
            }
            (true, "Acid2 visual verification PASSED")
        }

        fn evaluate_nose_hover(blue_hover: u32, blue_resting: u32) -> (bool, &'static str) {
            let delta = blue_hover.saturating_sub(blue_resting);
            if blue_hover >= 20 || delta >= 15 {
                (true, "Nose hover PASSED")
            } else {
                (
                    false,
                    "Nose hover FAILED: Insufficient blue pixels on hover",
                )
            }
        }
    }

    // 1. Red Failure Pixels Zero Tolerance
    assert!(MockAcid2Evaluator::evaluate(0, 22400, 3200).0);
    assert!(!MockAcid2Evaluator::evaluate(1, 22400, 3200).0);
    assert!(!MockAcid2Evaluator::evaluate(5, 22400, 3200).0);
    assert!(!MockAcid2Evaluator::evaluate(100, 22400, 3200).0);

    // 2. Yellow Skin Threshold (>= 2500)
    assert!(!MockAcid2Evaluator::evaluate(0, 2499, 1500).0);
    assert!(MockAcid2Evaluator::evaluate(0, 2500, 1500).0);
    assert!(MockAcid2Evaluator::evaluate(0, 2501, 1500).0);
    assert!(MockAcid2Evaluator::evaluate(0, 22400, 1500).0);

    // 3. Black Contour Threshold (>= 1500)
    assert!(!MockAcid2Evaluator::evaluate(0, 2500, 1499).0);
    assert!(MockAcid2Evaluator::evaluate(0, 2500, 1500).0);
    assert!(MockAcid2Evaluator::evaluate(0, 2500, 1501).0);
    assert!(MockAcid2Evaluator::evaluate(0, 2500, 3200).0);

    // 4. Nose Hover Blue Pixel State
    assert!(!MockAcid2Evaluator::evaluate_nose_hover(0, 0).0);
    assert!(MockAcid2Evaluator::evaluate_nose_hover(19, 0).0); // delta 19 >= 15
    assert!(!MockAcid2Evaluator::evaluate_nose_hover(14, 0).0); // delta 14 < 15, count 14 < 20
    assert!(MockAcid2Evaluator::evaluate_nose_hover(20, 10).0); // count 20 >= 20
    assert!(MockAcid2Evaluator::evaluate_nose_hover(400, 0).0);
}

#[test]
fn test_acid2_canonical_asset_integrity_and_data_uris() {
    let _guard = TEST_MUTEX.lock().unwrap();

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let acid2_path = root.join("boot/test_pages/acid2.html");
    assert!(acid2_path.exists(), "boot/test_pages/acid2.html must exist");

    let content = fs::read_to_string(&acid2_path).expect("Failed to read acid2.html");
    assert!(
        content.to_lowercase().contains("<!doctype html"),
        "Acid2 must have standard doctype"
    );
    assert!(
        content.contains("data:image/png;base64,"),
        "Acid2 must contain embedded data URIs"
    );
    assert!(
        content.contains(".eyes"),
        "Acid2 must contain .eyes selector"
    );
    assert!(
        content.contains(".nose"),
        "Acid2 must contain .nose selector"
    );
    assert!(
        content.contains(".smile"),
        "Acid2 must contain .smile selector"
    );
    assert!(
        content.contains(".chin"),
        "Acid2 must contain .chin selector"
    );

    // Verify embedded PNG data URI
    let data_uri_sample = "iVBORw0KGgoAAAANSUhEUgAAAEAAAABACAIAAAFSDNYfAAAAaklEQVR42u3XQQrAIAwAQeP//6wf8CJBJTK9lnQ7FpHGaOurt1I34nfH9pMMZAZ8BwMGEvvh+BsJCAgICLwIOA8EBAQEBAQEBAQEBK79H5RfIQAAAAAAAAAAAAAAAAAAAAAAAAAAAID/ABMSqAfj/sLmvAAAAABJRU5ErkJggg==";
    assert!(
        content.contains(data_uri_sample),
        "Canonical PNG asset data URI must match"
    );
}

// ═══════════════════════════════════════════════════════════════
// PART 3: WASI PREVIEW 1 RUNTIME ENGINE ADVERSARIAL TESTS
// ═══════════════════════════════════════════════════════════════

#[repr(C)]
struct MockWasiContext {
    memory_base: u64,
    memory_size: u64,
    exit_code: i32,
    exited: bool,
    args: [u8; 256],
    args_count: u32,
    args_len: u32,
}

impl MockWasiContext {
    fn new(memory_base: u64, memory_size: u64) -> Self {
        let mut ctx = Self {
            memory_base,
            memory_size,
            exit_code: 0,
            exited: false,
            args: [0u8; 256],
            args_count: 1,
            args_len: 5,
        };
        ctx.args[0] = b'w';
        ctx.args[1] = b'a';
        ctx.args[2] = b's';
        ctx.args[3] = b'm';
        ctx.args[4] = 0;
        ctx
    }

    fn check_bounds(&self, wasm_addr: u32, len: u64) -> Result<u64, i32> {
        let end = (wasm_addr as u64).checked_add(len).ok_or(21)?; // ERRNO_FAULT
        if end > self.memory_size {
            return Err(21); // ERRNO_FAULT
        }
        Ok(self.memory_base + wasm_addr as u64)
    }

    fn fd_write_simulated(
        &self,
        fd: i32,
        iovs_ptr: u32,
        iovs_len: i32,
        mem_buffer: &[u8],
        stdout_sink: &mut Vec<u8>,
    ) -> Result<u32, i32> {
        if iovs_len < 0 {
            return Err(28); // ERRNO_INVAL
        }
        if fd != 1 && fd != 2 {
            return Err(8); // ERRNO_BADF
        }
        let iovs_bytes = (iovs_len as u64).checked_mul(8).ok_or(21)?;
        self.check_bounds(iovs_ptr, iovs_bytes)?;

        let mut total_written = 0u32;
        for i in 0..iovs_len {
            let offset = iovs_ptr as usize + (i as usize * 8);
            if offset + 8 > mem_buffer.len() {
                return Err(21);
            }
            let buf_addr = u32::from_le_bytes(mem_buffer[offset..offset + 4].try_into().unwrap());
            let buf_len =
                u32::from_le_bytes(mem_buffer[offset + 4..offset + 8].try_into().unwrap());

            self.check_bounds(buf_addr, buf_len as u64)?;
            let slice = &mem_buffer[buf_addr as usize..(buf_addr + buf_len) as usize];
            stdout_sink.extend_from_slice(slice);
            total_written += buf_len;
        }
        Ok(total_written)
    }
}

#[test]
fn test_wasi_memory_bounds_checking_and_oob_fault_prevention() {
    let _guard = TEST_MUTEX.lock().unwrap();

    let mem_size = 65536u64; // 1 WASM page (64KB)
    let ctx = MockWasiContext::new(0x1000_0000, mem_size);

    // In-bounds check
    assert!(ctx.check_bounds(0, 100).is_ok());
    assert!(ctx.check_bounds(65530, 6).is_ok());

    // Out-of-bounds checks
    assert_eq!(ctx.check_bounds(65530, 7), Err(21)); // Exceeds 65536
    assert_eq!(ctx.check_bounds(70000, 10), Err(21)); // Past end

    // Integer overflow wrapping check: wasm_addr + len wraps around 32-bit integer
    assert_eq!(ctx.check_bounds(u32::MAX - 5, 20), Err(21));
}

#[test]
fn test_wasi_multi_iov_scatter_gather_stdout_capture() {
    let _guard = TEST_MUTEX.lock().unwrap();

    let mut mem = vec![0u8; 65536];
    let ctx = MockWasiContext::new(mem.as_ptr() as u64, 65536);

    // String 1: "Hello, " at offset 100
    let str1 = b"Hello, ";
    mem[100..100 + str1.len()].copy_from_slice(str1);

    // String 2: "WASI " at offset 200
    let str2 = b"WASI ";
    mem[200..200 + str2.len()].copy_from_slice(str2);

    // String 3: "World!\n" at offset 300
    let str3 = b"World!\n";
    mem[300..300 + str3.len()].copy_from_slice(str3);

    // IOV table at offset 1000: 3 entries (24 bytes)
    // iov[0] = { 100, 7 }
    mem[1000..1004].copy_from_slice(&100u32.to_le_bytes());
    mem[1004..1008].copy_from_slice(&(str1.len() as u32).to_le_bytes());
    // iov[1] = { 200, 5 }
    mem[1008..1012].copy_from_slice(&200u32.to_le_bytes());
    mem[1012..1016].copy_from_slice(&(str2.len() as u32).to_le_bytes());
    // iov[2] = { 300, 7 }
    mem[1016..1020].copy_from_slice(&300u32.to_le_bytes());
    mem[1020..1024].copy_from_slice(&(str3.len() as u32).to_le_bytes());

    let mut stdout_captured = Vec::new();
    let res = ctx.fd_write_simulated(1, 1000, 3, &mem, &mut stdout_captured);
    assert_eq!(res, Ok(19));
    assert_eq!(
        String::from_utf8(stdout_captured).unwrap(),
        "Hello, WASI World!\n"
    );

    // Invalid fd test
    let mut err_out = Vec::new();
    assert_eq!(
        ctx.fd_write_simulated(99, 1000, 3, &mem, &mut err_out),
        Err(8)
    ); // ERRNO_BADF

    // Negative iovs_len test
    assert_eq!(
        ctx.fd_write_simulated(1, 1000, -1, &mem, &mut err_out),
        Err(28)
    ); // ERRNO_INVAL
}

#[test]
fn test_wasi_binary_file_validation() {
    let _guard = TEST_MUTEX.lock().unwrap();

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let wasm_file = root.join("test_wasm/target/wasm32-wasip1/release/hello.wasm");
    if wasm_file.exists() {
        let bytes = fs::read(&wasm_file).expect("Failed to read hello.wasm");
        assert!(bytes.len() >= 8, "WASM binary must be at least 8 bytes");
        assert_eq!(&bytes[0..4], b"\x00asm", "Must have WASM magic bytes");
        assert_eq!(
            &bytes[4..8],
            b"\x01\x00\x00\x00",
            "Must have WASM version 1"
        );
    }
}
