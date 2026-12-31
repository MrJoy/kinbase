use std::cmp::Ordering::{self, Equal, Greater, Less};

use kinbase::score::Rational;

const N: i128 = 1_i128 << 80;

fn ratio(num: i128, den: i128) -> Rational {
    Rational { num, den }
}

fn orders(a: Rational, b: Rational) -> (Ordering, Ordering) {
    (a.cmp_value(b), b.cmp_value(a))
}

#[test]
fn large_neighbors_do_not_tie() {
    // The cross products are N² and N² - 1, both outside i128.
    let a = ratio(N, N + 1);
    let b = ratio(N - 1, N);
    assert_eq!(orders(a, b), (Greater, Less));
}

#[test]
fn negating_large_neighbors_reverses_the_order() {
    let a = ratio(-N, N + 1);
    let b = ratio(-(N - 1), N);
    assert_eq!(orders(a, b), (Less, Greater));
}

#[test]
fn scaling_preserves_ties_with_and_without_overflow() {
    let a = ratio(2 * N, 3 * N);
    for scale in [1, -1, 2 * N, -2 * N] {
        let b = ratio(2 * scale, 3 * scale);
        assert_eq!(a.cmp_value(b), Equal, "scale = {scale}");
    }
}

#[test]
fn one_cross_product_exceeds_i128_max_by_one() {
    let a = ratio(1_i128 << 126, 1);
    let b = ratio(i128::MAX, 2);
    assert_eq!(orders(a, b), (Greater, Less));
}

#[test]
fn minimum_numerator_over_negative_one_exceeds_i128_max() {
    let a = ratio(i128::MIN, -1);
    let b = ratio(i128::MAX, 1);
    assert_eq!(orders(a, b), (Greater, Less));
}

#[test]
fn minimum_denominator_has_greater_magnitude_than_i128_max() {
    // 3/2^127 < 3/(2^127 - 1), with both cross products below i128::MIN.
    let a = ratio(-3, i128::MIN);
    let b = ratio(3, i128::MAX);
    assert_eq!(orders(a, b), (Less, Greater));
}

#[test]
fn small_fractions_compare_by_value() {
    assert_eq!(ratio(2, 3).cmp_value(ratio(3, 5)), Greater);
}

#[test]
fn negative_denominator_changes_the_sign() {
    assert_eq!(orders(ratio(1, -2), ratio(1, 3)), (Less, Greater));
}

#[test]
fn zero_is_equal_for_either_denominator_sign() {
    assert_eq!(ratio(0, -3).cmp_value(ratio(0, 1)), Equal);
}
