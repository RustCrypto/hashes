#![feature(test)]
extern crate test;

use digest::bench_update;
use gost94::Gost94Test;
use test::Bencher;

bench_update!(
    Gost94Test::default();
    gost94_test_10 10;
    gost94_test_100 100;
    gost94_test_1000 1000;
    gost94_test_10000 10000;
);
