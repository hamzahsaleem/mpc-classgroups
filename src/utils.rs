use std::collections::HashMap;
use std::ffi::c_ulong;
use bicycl::b_i_c_y_c_l::{CLHSMqk, Mpz, QFI, RandGen};
use bicycl::cpp_core::{CppBox, MutRef, Ref};
use bicycl::{cpp_core, MpzBox, PublicKeyBox, rust_vec_to_cpp};
use bicycl::cpp_std::VectorOfUchar;
use crypto12381::cg_encryption::keygen;
use crypto12381::rng::RAND_ChaCha20;
use crypto12381::scalar_bls12381::{curve_order, rand_scalar};
use crypto12381::utils::{big_to_mpz, get_cl};
use miracl_core_bls12381::bls12381::big::BIG;
use rand::Rng;
use crate::cg_polynomial::CGPolynomial;
use crate::config::Config;
use bicycl::b_i_c_y_c_l::utils::CLHSMPublicKeyOfCLHSMqk as PublicKey;

pub fn get_rng() -> CppBox<RandGen> {
    let seed = rand::thread_rng().gen::<[u8; 32]>();
    let seed_cpp = unsafe { rust_vec_to_cpp(seed.to_vec()) };
    let ref_seed: cpp_core::Ref<VectorOfUchar> = unsafe { cpp_core::Ref::from_raw_ref(&seed_cpp) };
    let seed_mpz = unsafe { Mpz::from_vector_of_uchar(ref_seed) };
    let ref_seed_mpz: cpp_core::Ref<Mpz> = unsafe{cpp_core::Ref::from_raw_ref(&seed_mpz)};
    let rng_cpp = unsafe { RandGen::new_1a(ref_seed_mpz) };
    return rng_cpp;
}

pub fn get_rand_big() -> BIG{
    let seed = rand::thread_rng().gen::<[u8; 32]>();
    let rng = &mut RAND_ChaCha20::new(seed);
    rand_scalar(rng)
}

pub unsafe fn modmul_mpz(a: &MpzBox, b: &MpzBox) -> MpzBox{
    let mut result = Mpz::new();
    let mutref_result: cpp_core::MutRef<Mpz> = unsafe {cpp_core::MutRef::from_raw_ref(&mut result)};
    let ref_result: cpp_core::Ref<Mpz> = unsafe {cpp_core::Ref::from_raw_ref(&mut result)};
    Mpz::mul_mpz2_mpz(mutref_result,&a.0,&b.0);
    let curve_order = curve_order();
    let curver_order_mpz = big_to_mpz(curve_order);
    Mpz::mod_(mutref_result,ref_result,&curver_order_mpz);
    return MpzBox(result);
}

pub unsafe fn mpz_factorial(n: usize) -> MpzBox{
    let mut result = Mpz::from_ulong(1);
    let mutref_result: cpp_core::MutRef<Mpz> = unsafe {cpp_core::MutRef::from_raw_ref(&mut result)};
    let ref_result: cpp_core::Ref<Mpz> = unsafe {cpp_core::Ref::from_raw_ref(&mut result)};
    for i in 2..n+1{
        Mpz::mul_mpz_mpz_ulong(mutref_result, ref_result, i as c_ulong)
    }

    return MpzBox(result);
}

pub unsafe fn mpz_subtract(a: &MpzBox, b: &MpzBox) -> MpzBox{
    let mut result = Mpz::new();
    let mutref_result: cpp_core::MutRef<Mpz> = unsafe {cpp_core::MutRef::from_raw_ref(&mut result)};
    let ref_mpz_a: cpp_core::Ref<Mpz> = unsafe {cpp_core::Ref::from_raw_ref(&*a.0)};
    let ref_mpz_b: cpp_core::Ref<Mpz> = unsafe {cpp_core::Ref::from_raw_ref(&*b.0)};
    unsafe { Mpz::sub_mpz2_mpz(mutref_result, ref_mpz_a, ref_mpz_b); }
    return MpzBox(result);
}

pub unsafe fn mpz_add_assign(lhs: &mut MpzBox, rhs: &MpzBox){
    let mutref_result: cpp_core::MutRef<Mpz> = unsafe {cpp_core::MutRef::from_raw_ref(&mut lhs.0)};
    let ref_result: cpp_core::Ref<Mpz> = unsafe {cpp_core::Ref::from_raw_ref(&mut lhs.0)};
    let ref_mpz_rhc: cpp_core::Ref<Mpz> = unsafe {cpp_core::Ref::from_raw_ref(&*rhs.0)};
    unsafe { Mpz::add_mpz2_mpz(mutref_result, ref_result, ref_mpz_rhc); }
}

pub unsafe fn mpz_mul_assign(lhs: &mut MpzBox, rhs: &MpzBox){
    let mutref_result: cpp_core::MutRef<Mpz> = unsafe {cpp_core::MutRef::from_raw_ref(&mut lhs.0)};
    let ref_result: cpp_core::Ref<Mpz> = unsafe {cpp_core::Ref::from_raw_ref(&mut lhs.0)};
    let ref_mpz_rhc: cpp_core::Ref<Mpz> = unsafe {cpp_core::Ref::from_raw_ref(&*rhs.0)};
    unsafe { Mpz::mul_mpz2_mpz(mutref_result, ref_result, ref_mpz_rhc); }
}

pub unsafe fn mpz_mul(a: &MpzBox, b: &MpzBox) -> MpzBox{
    let mut result = MpzBox(Mpz::from_ulong(0));
    let mutref_result: MutRef<Mpz> = unsafe {MutRef::from_raw_ref(&mut result.0)};
    let ref_a: Ref<Mpz> = unsafe {Ref::from_raw_ref(&a.0)};
    let ref_b: Ref<Mpz> = unsafe {Ref::from_raw_ref(&b.0)};
    unsafe { Mpz::mul_mpz2_mpz(mutref_result, ref_a, ref_b); }
    return result;
}

pub unsafe fn mpz_add_mul(a: &MpzBox, b: &MpzBox, c: &MpzBox) -> MpzBox{
    let mut result = a.clone();
    let mutref_result: cpp_core::MutRef<Mpz> = unsafe {cpp_core::MutRef::from_raw_ref(&mut result.0)};

    let ref_b: cpp_core::Ref<Mpz> = unsafe {cpp_core::Ref::from_raw_ref(&b.0)};
    let ref_c: cpp_core::Ref<Mpz> = unsafe {cpp_core::Ref::from_raw_ref(&c.0)};
    unsafe { Mpz::addmul(mutref_result, ref_b, ref_c); }
    return result;
}

pub unsafe fn mpz_pow_2k(bit_count : usize) -> MpzBox{
    let mpz_one = MpzBox(Mpz::from_ulong(1));
    let ref_one: cpp_core::Ref<Mpz> = unsafe {cpp_core::Ref::from_raw_ref(&mpz_one.0)};
    let mut result = MpzBox(Mpz::new());
    let mutref_result: cpp_core::MutRef<Mpz> = unsafe {cpp_core::MutRef::from_raw_ref(&mut result.0)};
    Mpz::mulby_2k(mutref_result, ref_one, bit_count as c_ulong);
    return result;
}

pub unsafe fn mpz_div(num: &MpzBox, denom: &MpzBox)-> MpzBox{

    let mut result = MpzBox(Mpz::new());
    let mutref_mpz_result: MutRef<Mpz> = unsafe{MutRef::from_raw_ref(&mut *result.0)};
    let ref_mpz_num: Ref<Mpz> = unsafe{Ref::from_raw_ref(&num.0)};
    let ref_mpz_denom: Ref<Mpz> = unsafe{Ref::from_raw_ref(&denom.0)};
    Mpz::divexact(mutref_mpz_result, ref_mpz_num, ref_mpz_denom);
    return result;
}

pub unsafe fn mpz_one() -> MpzBox{
    MpzBox(Mpz::from_ulong(1))
}

pub unsafe fn generate_cg_keys_centralized(config: &Config) -> (HashMap<usize, MpzBox>, HashMap<usize, PublicKeyBox>, PublicKeyBox) {

    let c = get_cl();
    let ref_c: Ref<CLHSMqk> = Ref::from_raw_ref(&c);
    let mut rng = get_rng();
    let associated_data = Vec::new();
    let mut decryption_key_shares = HashMap::new();
    let mut encryption_key_shares = HashMap::new();

    // Aggregate encryption and decryption keys
    let (mut decryption_key, encryption_key, _) = keygen(&c, &mut rng, &associated_data);

    let decryption_key_mpz = MpzBox(decryption_key.0.get_mpz());

    // Creating shares of encryption and decryption keys
    // set f(0) = x*delta
    let mut rand_poly = CGPolynomial::random(&config, &c, &mut rng);
    let delta = mpz_factorial(config.num_nodes);
    let dk_delta = mpz_mul(&delta, &decryption_key_mpz);
    rand_poly.coefficients[0] = dk_delta.clone();

    for i in 0..config.num_nodes{
        let x = MpzBox(Mpz::from_ulong((i + 1) as c_ulong));
        let dk_share_mpz = rand_poly.evaluate_at(&x);
        decryption_key_shares.insert(i,dk_share_mpz.clone());

        //encryption_key_share = g^(dk_share*delta)
        let delta_dk_share = mpz_mul(&dk_share_mpz, &delta);
        let ref_mpz_delta_dk_share: Ref<Mpz> = Ref::from_raw_ref(&delta_dk_share.0);

        let mut ek_share = QFI::new_0a();
        let mutref_qfi_ek_share: MutRef<QFI> = MutRef::from_raw_ref(&mut ek_share);
        let ref_qfi_ek_share: Ref<QFI> = Ref::from_raw_ref(&ek_share);
        c.power_of_h(mutref_qfi_ek_share, ref_mpz_delta_dk_share);
        let encryption_key_share = PublicKey::from_c_l_h_s_mqk_q_f_i(ref_c, ref_qfi_ek_share);
        encryption_key_shares.insert(i,PublicKeyBox(encryption_key_share));
    }

    //encryption_key = g^(dk*delta^3)
    let mut delta_cube = mpz_mul(&delta, &delta);
    mpz_mul_assign(&mut delta_cube, &delta);
    let ref_mpz_delta_cube: Ref<Mpz> = Ref::from_raw_ref(&delta_cube.0);

    let mut pk_delta_cube = QFI::new_0a();
    let mutref_qfi_pk_delta_cube: MutRef<QFI> = MutRef::from_raw_ref(&mut pk_delta_cube);
    let ref_qfi_pk_delta_cube: Ref<QFI> = Ref::from_raw_ref(&pk_delta_cube);

    encryption_key.0.exponentiation(ref_c, mutref_qfi_pk_delta_cube, ref_mpz_delta_cube);
    let encryption_key_delta_cube = PublicKeyBox(PublicKey::from_c_l_h_s_mqk_q_f_i(ref_c, ref_qfi_pk_delta_cube));

    return (decryption_key_shares, encryption_key_shares, encryption_key_delta_cube);
}
