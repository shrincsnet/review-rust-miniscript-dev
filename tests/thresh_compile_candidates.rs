// SPDX-License-Identifier: CC0-1.0

//! Regression tests: compiling a threshold policy must keep valid `multi`
//! candidates and must not abort early when the children are not all
//! dissatisfiable.

#![cfg(feature = "compiler")]

use std::str::FromStr;

use miniscript::policy::Concrete;
use miniscript::{BareCtx, Segwitv0};

const A: &str = "02d7924d4f7d43ea965a465ae3095ff41131e5946f3c85f79e44adbcf8e27e080e";
const B: &str = "03fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556";
const C: &str = "025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee6357";

fn policy(s: &str) -> Concrete<String> { Concrete::<String>::from_str(s).unwrap() }

#[test]
fn bare_two_of_three_compiles_to_multi() {
    let p = policy(&format!("thresh(2,pk({}),pk({}),pk({}))", A, B, C));
    let ms = p.compile::<BareCtx>().expect("bare 2-of-3 must compile");
    assert!(ms.to_string().starts_with("multi(2,"), "got {}", ms);
}

#[test]
fn segwitv0_n_of_n_compiles() {
    let p = policy(&format!("thresh(3,pk({}),pk({}),pk({}))", A, B, C));
    p.compile::<Segwitv0>().expect("segwitv0 3-of-3 must compile");
}

#[test]
fn multi_not_worse_than_and_form() {
    let thresh = policy(&format!("thresh(3,pk({}),pk({}),pk({}))", A, B, C));
    let and = policy(&format!("and(and(pk({}),pk({})),pk({}))", A, B, C));
    let t = thresh.compile::<Segwitv0>().unwrap();
    let a = and.compile::<Segwitv0>().unwrap();
    assert!(t.script_size() <= a.script_size());
}
