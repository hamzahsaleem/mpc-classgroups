use std::borrow::Borrow;
use std::{iter, ops};
use std::ffi::c_ulong;
use bicycl::b_i_c_y_c_l::{CLHSMqk, Mpz, RandGen};
use bicycl::{cpp_core, MpzBox};
use bicycl::cpp_core::CppBox;
use crypto12381::constants::LAMBDA_ST_BITS;
use crate::config::Config;
use crate::utils::{mpz_add_assign, mpz_mul_assign};

/// A univariate polynomial
/// Note: The polynomial terms are: coefficients[i] * x^i
///       E.g. 3 + 2x + x^2 - x^4 is encoded as:
///       Polynomial{ coefficients: [3,2,1,0,-1] }
#[derive(Clone, Debug)]
pub struct CGPolynomial {
    pub coefficients: Vec<MpzBox>,
}

impl PartialEq<Self> for CGPolynomial {
    fn eq(&self, other: &Self) -> bool {
        if self.coefficients.len() != other.coefficients.len() {
            return false;
        }
        self.coefficients.iter()
            .zip(&other.coefficients)
            .all(|(x, y)| {
                let ref_mpz_y: cpp_core::Ref<Mpz> = unsafe{cpp_core::Ref::from_raw_ref(&y.0)};
                x.0.eq(&ref_mpz_y)
            })
    }
}

/// Creates a new `Polynomial` instance from a vector of prime field elements
/// representing the coefficients of the polynomial.
impl From<Vec<MpzBox>> for CGPolynomial {
    fn from(coefficients: Vec<MpzBox>) -> Self {
        let mut ans = CGPolynomial { coefficients };
        unsafe { ans.remove_zeros(); }
        ans
    }
}

impl<B: Borrow<CGPolynomial>> ops::Add<B> for CGPolynomial {
    type Output = CGPolynomial;

    fn add(mut self, rhs: B) -> CGPolynomial {
        self += rhs;
        self
    }
}

impl<B: Borrow<CGPolynomial>> ops::AddAssign<B> for CGPolynomial {
    fn add_assign(&mut self, rhs: B) {
        let len = self.coefficients.len();
        let rhs_len = rhs.borrow().coefficients.len();
        if rhs_len > len {
            unsafe { self.coefficients.resize(rhs_len, MpzBox(Mpz::new())); }
        }
        for (self_c, rhs_c) in self.coefficients.iter_mut().zip(&rhs.borrow().coefficients) {
            unsafe { mpz_add_assign(self_c, rhs_c); }
        }
        unsafe { self.remove_zeros(); }
    }
}


impl CGPolynomial {
    /// Returns the polynomial with constant value `0`.
    pub fn zero() -> Self {
        CGPolynomial {
            coefficients: vec![],
        }
    }

    // Reference: Section 3: https://www.ndss-symposium.org/wp-content/uploads/2024-601-paper.pdf
    unsafe fn get_randomness_bound(c: &CppBox<CLHSMqk>, config: &Config) -> usize{
        let mut randomness_bits = c.encrypt_randomness_bound().nbits() + 1;
        randomness_bits+= 2*(f64::log2(config.threshold as f64).floor()) as usize;
        randomness_bits+= (config.num_nodes as f64 *(f64::log2(config.num_nodes as f64).floor())) as usize;
        randomness_bits+=LAMBDA_ST_BITS;
        randomness_bits
    }

    /// Creates a random polynomial with num_coeff = config.threshold.
    pub fn random(config: &Config, c: &CppBox<CLHSMqk>, rng: &mut CppBox<RandGen>) -> Self {
        let coefficients: Vec<_> = iter::repeat(())
            .map(|()| unsafe{MpzBox(rng.random_mpz_2exp(CGPolynomial::get_randomness_bound(c, config) as c_ulong))})
            .take(config.threshold as usize)
            .collect();
        CGPolynomial::from(coefficients)
    }

    pub fn constant(c: MpzBox) -> Self {
        CGPolynomial::from(vec![c])
    }

    /// Remove trailing zeros; this should be applied by internal constructors
    /// to get the canonical representation of each polynomial.
    pub unsafe fn remove_zeros(&mut self) {
        let zeros = self
            .coefficients
            .iter()
            .rev()
            .take_while(|c| c.0.is_zero())
            .count();
        let len = self.coefficients.len() - zeros;
        self.coefficients.truncate(len)
    }

    /// Returns `true` if the polynomial is the constant value `0`.
    pub unsafe fn is_zero(&self) -> bool {
        self.coefficients
            .iter()
            .all(|coefficient| coefficient.0.is_zero())
    }

    /// Evaluate the polynomial at x
    /// Note: This uses Horner's method: https://en.wikipedia.org/wiki/Horner%27s_method
    pub unsafe fn evaluate_at(&self, x: &MpzBox) -> MpzBox {
        let mut coefficients = self.coefficients.iter().rev();
        let first = coefficients.next();
        match first {
            None => MpzBox(Mpz::new()),
            Some(ans) => {
                let mut ans: MpzBox = ans.clone();
                for coeff in coefficients {
                    mpz_mul_assign(&mut ans, x);
                    mpz_add_assign(&mut ans, coeff);
                }
                ans
            }
        }
    }
}