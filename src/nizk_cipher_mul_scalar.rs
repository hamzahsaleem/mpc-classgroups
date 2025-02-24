use std::ffi::c_ulong;
use bicycl::{CiphertextBox, CLBox, cpp_core, MpzBox, PublicKeyBox, QFIBox};
use bicycl::b_i_c_y_c_l::{CLHSMqk, Mpz, QFI, RandGen};
use crypto12381::constants::{LAMBDA_BITS, LAMBDA_ST_BITS};
use crypto12381::random_oracle::{HashedMap, random_oracle_to_scalar};
use miracl_core_bls12381::{
    bls12381::{
        big::BIG,
    },
};
use crate::utils::{get_rand_big, mpz_add_assign, mpz_add_mul, mpz_pow_2k};
use crypto12381::utils::big_to_mpz;
use crate::nizk_part_dec::ZkProofError;
use bicycl::b_i_c_y_c_l::utils::{CLHSMCipherTextOfCLHSMqk as CipherText};
const DOMAIN_PROOF_OF_CIPHER_MUL_SCALAR_CHALLENGE: &str = "crypto-cg-zk-proof-of-cipher_mul_scalar-challenge";

#[derive(Clone, Debug)]
pub struct CipherMulInstance {
    pub g_delta_sq : QFIBox,
    pub pk: PublicKeyBox,
    pub cipher_a: CiphertextBox,
    pub cipher_a_bj: CiphertextBox,
}

pub struct CipherMulWitness {
    pub r: MpzBox,
    pub x: MpzBox,
}

#[derive(Clone, Debug)]
pub struct ZkProofCipherMul {
    pub cc1: QFIBox,
    pub cc2: QFIBox,
    pub z1: MpzBox,
    pub z2: MpzBox,
}

fn cipher_mul_proof_challenge(dleq_instance: &CipherMulInstance) -> BIG {
    let mut map = HashedMap::new();
    map.insert_hashed("g_delta_sq", &dleq_instance.g_delta_sq);
    map.insert_hashed("ek", &dleq_instance.pk);
    map.insert_hashed("cipher_a", &dleq_instance.cipher_a);
    map.insert_hashed("cipher_a_bshare", &dleq_instance.cipher_a_bj);
    random_oracle_to_scalar(DOMAIN_PROOF_OF_CIPHER_MUL_SCALAR_CHALLENGE, &map)
}

pub unsafe fn create_instance_cipher_mul(cipher_a: &CiphertextBox, cipher_a_bj: &CiphertextBox, pk: &PublicKeyBox, precomp_g_delta_sq: &QFIBox) -> CipherMulInstance {
    let instance = CipherMulInstance {
        g_delta_sq: precomp_g_delta_sq.clone(),
        pk: pk.clone(),
        cipher_a: cipher_a.clone(),
        cipher_a_bj: cipher_a_bj.clone(),
    };
    return instance;
}

pub unsafe fn prove_cipher_mul(rng: &mut RandGen, instance: &CipherMulInstance, witness: &CipherMulWitness, cl: &CLBox) -> ZkProofCipherMul {

    let ref_c: cpp_core::Ref<CLHSMqk> = cpp_core::Ref::from_raw_ref(&cl.0);

    let k_mpz = MpzBox(big_to_mpz(get_rand_big()));
    let ref_mpz_k: cpp_core::Ref<Mpz> = cpp_core::Ref::from_raw_ref(&k_mpz.0);
    let l = rng.random_mpz_2exp((cl.0.encrypt_randomness_bound().nbits() + LAMBDA_BITS + LAMBDA_ST_BITS) as c_ulong);
    let ref_l : cpp_core::Ref<Mpz> = cpp_core::Ref::from_raw_ref(&l);
    let l_mpz = MpzBox(l);

    let ref_cipher: cpp_core::Ref<CipherText> = unsafe {cpp_core::Ref::from_raw_ref(&instance.cipher_a.0)};
    let cipher_a_k = cl.0.scal_ciphertexts_c_l_h_s_m_mqk_c_l_h_s_m_cipher_text_of_c_l_h_s_mqk_mpz(ref_cipher, ref_mpz_k);

    let mut cc1 = QFI::new_0a();
    let ref_qfi_cc1: cpp_core::Ref<QFI> = cpp_core::Ref::from_raw_ref(&cc1);
    let mutref_cc1: cpp_core::MutRef<QFI> = cpp_core::MutRef::from_raw_ref(&mut cc1);
    let ref_g_delta_sq: cpp_core::Ref<QFI> = cpp_core::Ref::from_raw_ref(&instance.g_delta_sq.0);
    cl.0.cl_g().nupow_3a(mutref_cc1, ref_g_delta_sq, ref_l);
    let cc1_box = QFIBox(cc1);

    let mut cc2 = QFI::new_0a();
    let ref_qfi_cc2: cpp_core::Ref<QFI> = cpp_core::Ref::from_raw_ref(&cc2);
    let mutref_qfi_cc2: cpp_core::MutRef<QFI> = cpp_core::MutRef::from_raw_ref(&mut cc2);
    instance.pk.0.exponentiation(ref_c, mutref_qfi_cc2, &l_mpz.0);
    let cc2_box = QFIBox(cc2);

    cl.0.cl_delta().nucomp(mutref_cc1, ref_qfi_cc1, cipher_a_k.c1());
    cl.0.cl_delta().nucomp(mutref_qfi_cc2, ref_qfi_cc2, cipher_a_k.c2());

    // challenge: c = oracle(instance)
    let c = cipher_mul_proof_challenge(instance);
    let c_mpz = MpzBox(big_to_mpz(c));

    // z1 = k + cx
    let z1 = mpz_add_mul(&k_mpz, &c_mpz, &witness.x);
    // z2 = l + cr (in Z)
    let z2 = mpz_add_mul(&l_mpz, &c_mpz, &witness.r);

    ZkProofCipherMul { cc1: cc1_box, cc2: cc2_box, z1, z2 }
}

pub unsafe fn verify_cipher_mul(instance: &CipherMulInstance, nizk: &ZkProofCipherMul, cl: &CLBox) -> Result<(), ZkProofError> {

    let ref_cl: cpp_core::Ref<CLHSMqk> = unsafe {cpp_core::Ref::from_raw_ref(&cl.0)};
    let mut upper_bound = mpz_pow_2k(cl.0.encrypt_randomness_bound().nbits() + LAMBDA_BITS + LAMBDA_ST_BITS);
    mpz_add_assign(&mut upper_bound, &mpz_pow_2k(cl.0.encrypt_randomness_bound().nbits() + LAMBDA_BITS));

    // z2 ∈ [0,(2^(λd) + 1)(2^(λ).B)]
    if nizk.z2.0.lt(&Mpz::from_ulong(0).as_ref()) || nizk.z2.0.gt(&upper_bound.0.as_ref()){
        return Err(ZkProofError::InvalidProof);
    }

    let c = cipher_mul_proof_challenge(instance);
    let c_mpz = MpzBox(big_to_mpz(c));
    let ref_c : cpp_core::Ref<Mpz> = cpp_core::Ref::from_raw_ref(&c_mpz.0);
    let ref_z1 : cpp_core::Ref<Mpz> = cpp_core::Ref::from_raw_ref(&nizk.z1.0);
    let ref_z2: cpp_core::Ref<Mpz> = cpp_core::Ref::from_raw_ref(&nizk.z2.0);

    let ref_cipher_a: cpp_core::Ref<CipherText> = cpp_core::Ref::from_raw_ref(&instance.cipher_a.0);
    let cipher_a_z1 = cl.0.scal_ciphertexts_c_l_h_s_m_mqk_c_l_h_s_m_cipher_text_of_c_l_h_s_mqk_mpz(ref_cipher_a, ref_z1);
    let ref_cipher_a_bj: cpp_core::Ref<CipherText> = cpp_core::Ref::from_raw_ref(&instance.cipher_a_bj.0);
    let cipher_a_bj_c = cl.0.scal_ciphertexts_c_l_h_s_m_mqk_c_l_h_s_m_cipher_text_of_c_l_h_s_mqk_mpz(ref_cipher_a_bj, ref_c);

    let mut lhs = QFI::new_0a();
    let ref_lhs: cpp_core::Ref<QFI> = unsafe{cpp_core::Ref::from_raw_ref(&lhs)};
    let mutref_lhs: cpp_core::MutRef<QFI> = unsafe{cpp_core::MutRef::from_raw_ref(&mut lhs)};
    let ref_g_delta_sq: cpp_core::Ref<QFI> = unsafe{cpp_core::Ref::from_raw_ref(&instance.g_delta_sq.0)};
    cl.0.cl_g().nupow_3a(mutref_lhs, ref_g_delta_sq, ref_z2);
    cl.0.cl_delta().nucomp(mutref_lhs, ref_lhs, cipher_a_z1.c1());

    let mut rhs = QFI::new_0a();
    let mutref_rhs: cpp_core::MutRef<QFI> = unsafe{cpp_core::MutRef::from_raw_ref(&mut rhs)};
    let ref_rhs: cpp_core::Ref<QFI> = unsafe{cpp_core::Ref::from_raw_ref(&rhs)};
    let ref_c1_nizk: cpp_core::Ref<QFI> = unsafe{cpp_core::Ref::from_raw_ref(&nizk.cc1.0)};
    cl.0.cl_delta().nucomp(mutref_rhs, cipher_a_bj_c.c1(), ref_c1_nizk);

    if!(lhs == ref_rhs){
        return Err(ZkProofError::InvalidProof);
    }

    let mut lhs = QFI::new_0a();
    let ref_lhs: cpp_core::Ref<QFI> = unsafe{cpp_core::Ref::from_raw_ref(&lhs)};
    let mutref_lhs: cpp_core::MutRef<QFI> = unsafe{cpp_core::MutRef::from_raw_ref(&mut lhs)};
    instance.pk.0.exponentiation(ref_cl, mutref_lhs, &nizk.z2.0);
    cl.0.cl_delta().nucomp(mutref_lhs, ref_lhs, cipher_a_z1.c2());

    let mut rhs = QFI::new_0a();
    let mutref_rhs: cpp_core::MutRef<QFI> = unsafe{cpp_core::MutRef::from_raw_ref(&mut rhs)};
    let ref_rhs: cpp_core::Ref<QFI> = unsafe{cpp_core::Ref::from_raw_ref(&rhs)};
    let ref_c2_nizk: cpp_core::Ref<QFI> = unsafe{cpp_core::Ref::from_raw_ref(&nizk.cc2.0)};
    cl.0.cl_delta().nucomp(mutref_rhs, cipher_a_bj_c.c2(), ref_c2_nizk);

    if!(lhs == ref_rhs){
        return Err(ZkProofError::InvalidProof);
    }

    Ok(())
}


#[cfg(test)]
mod cipher_mul_proof_tests {
    use bicycl::{MpzBox};
    use crypto12381::utils::big_to_mpz;
    use crate::config::Config;
    use crate::mpc::MPC;
    use crate::nizk_cipher_mul_scalar::{create_instance_cipher_mul, verify_cipher_mul};
    use crate::utils::{generate_cg_keys_centralized, get_rand_big};

    #[test]
    fn test_proof_gen_verify(){
        let config = Config{ num_nodes:3, threshold:2 };
        let (sk_shares, pk_shares, committee_pk) = unsafe { generate_cg_keys_centralized(&config) };

        let mpc = unsafe{MPC::new(0, &sk_shares.get(&0).unwrap(), &pk_shares, &committee_pk, &config)};

        let a_big = get_rand_big();
        let cipher_with_proof_a = unsafe { mpc.encrypt(&a_big, false) };
        let b_big = get_rand_big();
        let b_mpz = MpzBox(unsafe { big_to_mpz(b_big) });
        let cipher_a_b = unsafe { mpc.scale_cipher_randomized(&cipher_with_proof_a.ciphertext, &b_mpz, true)};
        let instance = unsafe{create_instance_cipher_mul(&cipher_with_proof_a.ciphertext, &cipher_a_b.ciphertext, &mpc.encryption_key, &mpc.precomp_g_delta_sq)};
        unsafe { verify_cipher_mul(&instance, &cipher_a_b.proof.unwrap(), &mpc.cl_config).expect("Failed to verify proof"); }

    }

    #[test]
    fn test_wrong_instance_verification_failed(){
        let config = Config{ num_nodes:3, threshold:2 };
        let (sk_shares, pk_shares, committee_pk) = unsafe { generate_cg_keys_centralized(&config) };

        let mpc = unsafe{MPC::new(0, &sk_shares.get(&0).unwrap(), &pk_shares, &committee_pk, &config)};

        let a_big = get_rand_big();
        let cipher_with_proof_a = unsafe { mpc.encrypt(&a_big, false) };
        let b_big = get_rand_big();
        let b_mpz = MpzBox(unsafe { big_to_mpz(b_big) });
        let cipher_a_b = unsafe { mpc.scale_cipher_randomized(&cipher_with_proof_a.ciphertext, &b_mpz, true)};
        let instance = unsafe{create_instance_cipher_mul(&cipher_with_proof_a.ciphertext, &cipher_with_proof_a.ciphertext, &mpc.encryption_key, &mpc.precomp_g_delta_sq )};
        unsafe { assert!(verify_cipher_mul(&instance, &cipher_a_b.proof.unwrap(), &mpc.cl_config).is_err()); }
    }
}