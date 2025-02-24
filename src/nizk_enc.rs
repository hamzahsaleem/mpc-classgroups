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

const DOMAIN_PROOF_OF_ENC_CHALLENGE: &str = "crypto-cg-zk-proof-of-enc-challenge";

#[derive(Clone, Debug)]
pub struct EncInstance {
    pub g_delta_sq : QFIBox,
    pub pk: PublicKeyBox,
    pub cipher: CiphertextBox,
}

pub struct EncWitness {
    pub r: MpzBox,
    pub x: MpzBox,
}

#[derive(Clone, Debug)]
pub struct ZkProofEnc {
    pub cc1: QFIBox,
    pub cc2: QFIBox,
    pub z1: MpzBox,
    pub z2: MpzBox,
}

unsafe impl Send for ZkProofEnc {}
unsafe impl Sync for ZkProofEnc {}

fn enc_proof_challenge(dleq_instance: &EncInstance) -> BIG {
    let mut map = HashedMap::new();
    map.insert_hashed("g_delta_sq", &dleq_instance.g_delta_sq);
    map.insert_hashed("ek", &dleq_instance.pk);
    map.insert_hashed("cipher", &dleq_instance.cipher);
    random_oracle_to_scalar(DOMAIN_PROOF_OF_ENC_CHALLENGE, &map)
}

pub unsafe fn create_instance_enc(cipher: &CiphertextBox, pk: &PublicKeyBox, precomp_g_delta_sq: &QFIBox) -> EncInstance {
    let instance = EncInstance{
        g_delta_sq: precomp_g_delta_sq.clone(),
        pk: pk.clone(),
        cipher: cipher.clone(),
    };
    return instance;
}

pub unsafe fn prove_enc(rng: &mut RandGen, instance: &EncInstance, witness: &EncWitness, cl: &CLBox) -> ZkProofEnc {

    let ref_c: cpp_core::Ref<CLHSMqk> = cpp_core::Ref::from_raw_ref(&cl.0);

    let a = rng.random_mpz_2exp((cl.0.encrypt_randomness_bound().nbits() + LAMBDA_BITS + LAMBDA_ST_BITS) as c_ulong);
    let ref_a : cpp_core::Ref<Mpz> = cpp_core::Ref::from_raw_ref(&a);
    let a_mpz = MpzBox(a);

    // C0 = (g^(delta^2)) ^ a
    let mut cc1 = QFI::new_0a();
    let mutref_cc1: cpp_core::MutRef<QFI> = cpp_core::MutRef::from_raw_ref(&mut cc1);
    let ref_g_delta_sq: cpp_core::Ref<QFI> = cpp_core::Ref::from_raw_ref(&instance.g_delta_sq.0);
    cl.0.cl_g().nupow_3a(mutref_cc1, ref_g_delta_sq, ref_a);
    let cc1_box = QFIBox(cc1);

    let mut cc2 = QFI::new_0a();
    let ref_qfi_cc2: cpp_core::Ref<QFI> = cpp_core::Ref::from_raw_ref(&cc2);
    let mutref_qfi_cc2: cpp_core::MutRef<QFI> = cpp_core::MutRef::from_raw_ref(&mut cc2);

    let b_mpz = MpzBox(big_to_mpz(get_rand_big()));
    let ref_mpz_b: cpp_core::Ref<Mpz> = cpp_core::Ref::from_raw_ref(&b_mpz.0);
    let fm = cl.0.power_of_f(ref_mpz_b);
    let ref_qfi_fm: cpp_core::Ref<QFI> = cpp_core::Ref::from_raw_ref(&fm);

    instance.pk.0.exponentiation(ref_c, mutref_qfi_cc2, &a_mpz.0);  /* pk^a */
    cl.0.cl_delta().nucomp(mutref_qfi_cc2, ref_qfi_cc2, ref_qfi_fm); /* c2 = f^b*pk^a */
    let cc2_box = QFIBox(cc2);

    // challenge: c = oracle(instance)
    let c = enc_proof_challenge(instance);
    let c_mpz = MpzBox(big_to_mpz(c));

    // z1 = a + cr (in Z)
    let z1 = mpz_add_mul(&a_mpz, &c_mpz, &witness.r);
    // z2 = b + cx
    let z2 = mpz_add_mul(&b_mpz, &c_mpz, &witness.x);

    ZkProofEnc { cc1: cc1_box, cc2: cc2_box, z1, z2 }
}

pub unsafe fn verify_enc(instance: &EncInstance, nizk: &ZkProofEnc, cl: &CLBox) -> Result<(), ZkProofError> {

    let ref_cl: cpp_core::Ref<CLHSMqk> = unsafe {cpp_core::Ref::from_raw_ref(&cl.0)};
    let mut upper_bound = mpz_pow_2k(cl.0.encrypt_randomness_bound().nbits() + LAMBDA_BITS + LAMBDA_ST_BITS);
    mpz_add_assign(&mut upper_bound, &mpz_pow_2k(cl.0.encrypt_randomness_bound().nbits() + LAMBDA_BITS));

    // z ∈ [0,(2^(λd) + 1)(2^(λ).B)]
    if nizk.z1.0.lt(&Mpz::from_ulong(0).as_ref()) || nizk.z1.0.gt(&upper_bound.0.as_ref()){
        return Err(ZkProofError::InvalidProof);
    }

    // (g^(delta^2))^z =? C1 . c1^c
    let c = enc_proof_challenge(instance);
    let c_mpz = MpzBox(big_to_mpz(c));
    let ref_c : cpp_core::Ref<Mpz> = unsafe {cpp_core::Ref::from_raw_ref(&c_mpz.0)};

    let ref_z1 : cpp_core::Ref<Mpz> = unsafe {cpp_core::Ref::from_raw_ref(&nizk.z1.0)};
    let mut lhs = QFI::new_0a();
    let mutref_lhs: cpp_core::MutRef<QFI> = unsafe{cpp_core::MutRef::from_raw_ref(&mut lhs)};
    let ref_g_delta_sq: cpp_core::Ref<QFI> = unsafe{cpp_core::Ref::from_raw_ref(&instance.g_delta_sq.0)};
    cl.0.cl_g().nupow_3a(mutref_lhs, ref_g_delta_sq, ref_z1);

    let ref_cc1: cpp_core::Ref<QFI> = unsafe{cpp_core::Ref::from_raw_ref(&nizk.cc1.0)};
    let mut rhs = QFI::new_0a();
    let mutref_rhs: cpp_core::MutRef<QFI> = unsafe{cpp_core::MutRef::from_raw_ref(&mut rhs)};
    let ref_rhs: cpp_core::Ref<QFI> = unsafe{cpp_core::Ref::from_raw_ref(&rhs)};
    let ref_c1 = instance.cipher.0.c1();
    cl.0.cl_g().nupow_3a(mutref_rhs, ref_c1, ref_c);
    cl.0.cl_delta().nucomp(mutref_rhs, ref_rhs, ref_cc1);

    if!(lhs == ref_rhs){
        return Err(ZkProofError::InvalidProof);
    }

    // f^z2 . pk^(z1) =? C2 . c2 ^ c
    let mut lhs = QFI::new_0a();
    let ref_lhs: cpp_core::Ref<QFI> = unsafe{cpp_core::Ref::from_raw_ref(&lhs)};
    let mutref_lhs: cpp_core::MutRef<QFI> = unsafe{cpp_core::MutRef::from_raw_ref(&mut lhs)};
    let mut rhs = QFI::new_0a();
    let mutref_rhs: cpp_core::MutRef<QFI> = unsafe{cpp_core::MutRef::from_raw_ref(&mut rhs)};
    let ref_rhs: cpp_core::Ref<QFI> = unsafe{cpp_core::Ref::from_raw_ref(&rhs)};

    let ref_mpz_z2: cpp_core::Ref<Mpz> = cpp_core::Ref::from_raw_ref(&nizk.z2.0);
    let fm = cl.0.power_of_f(ref_mpz_z2);
    let ref_qfi_fm: cpp_core::Ref<QFI> = cpp_core::Ref::from_raw_ref(&fm);
    instance.pk.0.exponentiation(ref_cl, mutref_lhs, &nizk.z1.0);  /* pk^z1 */
    cl.0.cl_delta().nucomp(mutref_lhs, ref_lhs, ref_qfi_fm); /* lhs = f^z2*pk^z1 */

    let ref_c2: cpp_core::Ref<QFI> = instance.cipher.0.c2();
    cl.0.cl_g().nupow_3a(mutref_rhs, ref_c2, ref_c);
    let ref_cc2: cpp_core::Ref<QFI> = unsafe{cpp_core::Ref::from_raw_ref(&nizk.cc2.0)};
    cl.0.cl_delta().nucomp(mutref_rhs, ref_rhs, ref_cc2);

    if!(lhs == ref_rhs){
        return Err(ZkProofError::InvalidProof);
    }

    Ok(())
}


#[cfg(test)]
mod enc_proof_tests {
    use crate::config::Config;
    use crate::mpc::MPC;
    use crate::nizk_enc::{create_instance_enc, verify_enc};
    use crate::utils::{generate_cg_keys_centralized, get_rand_big};

    #[test]
    fn test_proof_gen_verify(){
        let config = Config{ num_nodes:3, threshold:2 };
        let (sk_shares, pk_shares, committee_pk) = unsafe { generate_cg_keys_centralized(&config) };

        let mpc = unsafe{MPC::new(0, &sk_shares.get(&0).unwrap(), &pk_shares, &committee_pk, &config)};

        let x_big = get_rand_big();
        let cipher_with_proof_x = unsafe { mpc.encrypt(&x_big, true) };
        let instance = unsafe{create_instance_enc(&cipher_with_proof_x.ciphertext, &mpc.encryption_key, &mpc.precomp_g_delta_sq)};
        unsafe { verify_enc(&instance, &cipher_with_proof_x.proof.unwrap(), &mpc.cl_config).expect("Failed to verify proof"); }

    }
}