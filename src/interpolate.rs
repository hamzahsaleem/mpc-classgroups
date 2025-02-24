use std::ffi::c_ulong;
use bicycl::b_i_c_y_c_l::{CLHSMqk, Mpz, QFI};
use bicycl::cpp_core::{MutRef, Ref};
use bicycl::{MpzBox, QFIBox};
use crypto12381::interpolate::InterpolationError;
use rayon::prelude::*;
use crate::utils::{mpz_add_assign, mpz_mul, mpz_mul_assign, mpz_one, mpz_subtract};

unsafe fn contains_duplicates(scalars: &[MpzBox]) -> bool {
    let mut set = std::collections::HashSet::new();

    for scalar in scalars {
        if !set.insert(scalar.to_bytes()) {
            return true;
        }
    }

    false
}

/// Yields the polynomial-evaluation point `x` given the `index` of the
/// corresponding share.
///
/// The polynomial `f(x)` is computed at a value `x` for every share of a
/// threshold key. Shares are ordered and numbered `0...N`.
pub unsafe fn x_for_index(index: u32) -> MpzBox {
    // It is important that this is never zero and that values are unique.
    MpzBox(Mpz::from_ulong((index + 1) as c_ulong))
}

/// Compute the Lagrange coefficients at x=0.
/// delta=n! is multiplied in the numerator so that it becomes divisible by the denominator
///
/// # Arguments
/// * `samples` is a list of values x_0, x_1, ...x_n.
/// # Result
/// * `[lagrange_0, lagrange_1, ..., lagrange_n]` where:
///    * lagrange_i = numerator_i/denominator_i
///    * numerator_i = delta * x_0 * x_1 * ... * x_(i-1) * x_(i+1) * ... * x_n
///    * denominator_i = (x_0 - x_i) * (x_1 - x_i) * ... * (x_(i-1) - x_i) *
///      (x_(i+1) - x_i) * ... * (x_n - x_i)
/// # Errors
/// `ThresholdSignatureError::DuplicateX`: in case the interpolation points `samples` are not all distinct.
pub unsafe fn lagrange_coefficients_at_zero(samples: &[MpzBox], delta: &MpzBox) -> Result<Vec<MpzBox>, InterpolationError> {
    let len = samples.len();
    if len == 0 {
        return Ok(Vec::new());
    }
    if len == 1 {
        return Ok(vec![mpz_one()]);
    }

    if contains_duplicates(samples) {
        return Err(InterpolationError::DuplicateX);
    }

    // The j'th numerator is the product of all `x_prod[i]` for `i!=j`.
    // Note: The usual subtractions can be omitted as we are computing the Lagrange
    // coefficient at zero.
    let mut x_prod: Vec<MpzBox> = Vec::with_capacity(len);
    let mut tmp = mpz_one();
    x_prod.push(tmp.clone());
    for x in samples.iter().take(len - 1) {
        mpz_mul_assign(&mut tmp, x);
        x_prod.push(tmp.clone());
    }
    tmp = mpz_one();
    for (i, x) in samples[1..].iter().enumerate().rev() {
        mpz_mul_assign(&mut tmp, x);
        mpz_mul_assign(&mut x_prod[i], &tmp);
    }

    for (i, (lagrange_0, x_i)) in x_prod.iter_mut().zip(samples).enumerate() {
        // Compute the value at 0 of the Lagrange polynomial that is `0` at the other
        // data points but `1` at `x`.
        let mut denom = mpz_one();
        for (_, x_j) in samples.iter().enumerate().filter(|(j, _)| *j != i) {
            let diff = mpz_subtract(x_j, x_i);
            mpz_mul_assign(&mut denom, &diff);
        }

        //computing (delta*Li)/denom
        mpz_mul_assign(lagrange_0, delta);

        let ref_mpz_denom: Ref<Mpz> = unsafe{Ref::from_raw_ref(&denom.0)};
        let mutref_mpz_lagrange0: MutRef<Mpz> = unsafe{MutRef::from_raw_ref(&mut *lagrange_0.0)};
        let ref_mpz_lagrange0: Ref<Mpz> = unsafe{Ref::from_raw_ref(&*lagrange_0.0)};

        Mpz::divexact(mutref_mpz_lagrange0, ref_mpz_lagrange0, ref_mpz_denom);
    }
    Ok(x_prod)
}

/// Given a list of samples `(x, f(x))` for a integer polynomial `f`, returns
/// `f(0)`.
/// See: https://en.wikipedia.org/wiki/Shamir%27s_Secret_Sharing#Computationally_efficient_approach
/// # Arguments:
/// * `samples` contains the list of `(x, y)` points to be used in the interpolation.
/// # Returns
/// The secret * delta^2. If `samples` contains multiple entries for the same scalar `x`, only the first sample contributes toward the interpolation and the subsequent entries are discarded.
pub unsafe fn interpolate_cg_secret(samples: &[(MpzBox, MpzBox)], precomp_delta: &MpzBox) -> Result<MpzBox, InterpolationError> {
    let all_x: Vec<_> = samples.iter().map(|(x, _)| x.clone()).collect();
    let coefficients = lagrange_coefficients_at_zero(&all_x, &precomp_delta)?;
    let mut result = MpzBox(Mpz::from_ulong(0));
    for (coefficient, sample) in coefficients.iter().zip(samples.iter().map(|(_, y)| y)) {
        let prod = mpz_mul(&sample, coefficient);
        mpz_add_assign(&mut result, &prod);
    }
    Ok(result)
}

pub unsafe fn interpolate_cg_partial_decryptions(samples: &[(MpzBox, QFIBox)], c: &CLHSMqk, precomp_delta: &MpzBox) -> Result<QFIBox, InterpolationError> {
    let all_x: Vec<_> = samples.iter().map(|(x, _)| x.clone()).collect();
    let coefficients = lagrange_coefficients_at_zero(&all_x, &precomp_delta)?;

    let part_dec_lagrange_vec: Vec<QFIBox> = (0..samples.len()).into_par_iter().map(|i| {
        let mut part_dec_lagrange = QFIBox(QFI::new_0a());
        let mutref_qfi_part_dec_lagrange: MutRef<QFI> = unsafe { MutRef::from_raw_ref(&mut part_dec_lagrange.0) };

        let ref_qfi_sample: Ref<QFI> = unsafe { Ref::from_raw_ref(&samples[i].1.0) };
        let ref_mpz_lagrange: Ref<Mpz> = unsafe { Ref::from_raw_ref(&coefficients[i].0) };

        c.cl_g().nupow_3a(mutref_qfi_part_dec_lagrange, ref_qfi_sample, ref_mpz_lagrange);

        part_dec_lagrange
    }).collect();

    let mut result = part_dec_lagrange_vec[0].clone();
    let ref_qfi_result: Ref<QFI> = unsafe{Ref::from_raw_ref(&result.0)};
    let mutref_qfi_result: MutRef<QFI> = unsafe{MutRef::from_raw_ref(&mut result.0)};

    for i in 1..part_dec_lagrange_vec.len(){
        let ref_qfi_part_dec_lagrange: Ref<QFI> = unsafe { Ref::from_raw_ref(&part_dec_lagrange_vec[i].0) };
        c.cl_delta().nucomp(mutref_qfi_result, ref_qfi_result, ref_qfi_part_dec_lagrange);
    }
    Ok(result)
}