use std::ffi::c_ulong;
use bicycl::{CiphertextBox, CLBox, cpp_core, MpzBox, PublicKeyBox, QFIBox};
use bicycl::b_i_c_y_c_l::{Mpz, QFI, RandGen};
use crypto12381::constants::{LAMBDA_BITS, LAMBDA_ST_BITS};
use crypto12381::random_oracle::{HashedMap, random_oracle_to_scalar};
use miracl_core_bls12381::{
    bls12381::{
        big::BIG,
    },
};
use crate::utils::{mpz_add_assign, mpz_add_mul, mpz_pow_2k};
use crypto12381::utils::big_to_mpz;

const DOMAIN_PROOF_OF_PART_DEC_CHALLENGE: &str = "crypto-cg-zk-proof-of-partdec-challenge";

#[derive(Clone, Debug)]
pub struct PartDecInstance {
    pub g_delta : QFIBox,
    pub pk_share: PublicKeyBox,
    pub cipher_a_delta: QFIBox,
    pub part_dec: QFIBox,
}

pub struct PartDecWitness {
    pub sk_share: MpzBox,
}

#[derive(Clone, Debug)]
pub struct PartDecZkProof {
    pub rr: QFIBox,
    pub gg: QFIBox,
    pub z: MpzBox,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ZkProofError {
    InvalidProof,
    InvalidInstance,
}

fn partdec_proof_challenge(dleq_instance: &PartDecInstance) -> BIG {
    let mut map = HashedMap::new();
    map.insert_hashed("g_delta", &dleq_instance.g_delta);
    map.insert_hashed("ek_share", &dleq_instance.pk_share);
    map.insert_hashed("cipher_a_delta", &dleq_instance.cipher_a_delta);
    map.insert_hashed("cpd", &dleq_instance.part_dec);
    random_oracle_to_scalar(DOMAIN_PROOF_OF_PART_DEC_CHALLENGE, &map)
}

pub unsafe fn create_instance_partdec(cipher: &CiphertextBox, pk_share: &PublicKeyBox, partial_decrypt_share: &QFIBox, precomp_delta: &MpzBox, precomp_g_delta: &QFIBox, cl: &CLBox) -> PartDecInstance {

    let mut cipher_a_delta = QFIBox(unsafe { QFI::new_0a() });
    let mutref_cipher_a_delta: cpp_core::MutRef<QFI> = unsafe{cpp_core::MutRef::from_raw_ref(&mut cipher_a_delta.0)};
    unsafe { cl.0.cl_g().nupow_3a(mutref_cipher_a_delta, cipher.0.c1(), &precomp_delta.0); }

    let instance = PartDecInstance{
        g_delta: precomp_g_delta.clone(),
        pk_share: pk_share.clone(),
        cipher_a_delta: cipher_a_delta,
        part_dec: partial_decrypt_share.clone(),
    };

    return instance;
}

pub unsafe fn prove_partdec(rng: &mut RandGen, instance: &PartDecInstance, witness: &PartDecWitness, cl: &CLBox) -> PartDecZkProof {

    let a = unsafe{rng.random_mpz_2exp((cl.0.encrypt_randomness_bound().nbits() + LAMBDA_BITS + LAMBDA_ST_BITS) as c_ulong)};
    let ref_a : cpp_core::Ref<Mpz> = unsafe {cpp_core::Ref::from_raw_ref(&a)};
    let a_mpz = MpzBox(a);

    // R = (g^delta) ^ a
    let mut rr = QFI::new_0a();
    let mutref_rr: cpp_core::MutRef<QFI> = unsafe{cpp_core::MutRef::from_raw_ref(&mut rr)};
    let ref_g_delta: cpp_core::Ref<QFI> = unsafe{cpp_core::Ref::from_raw_ref(&instance.g_delta.0)};
    cl.0.cl_g().nupow_3a(mutref_rr, ref_g_delta, ref_a);
    let rr_box = QFIBox(rr);

    // G = (c0^delta) ^ a
    let mut gg = QFI::new_0a();
    let mutref_gg: cpp_core::MutRef<QFI> = unsafe{cpp_core::MutRef::from_raw_ref(&mut gg)};
    let ref_c0_delta: cpp_core::Ref<QFI> = unsafe{cpp_core::Ref::from_raw_ref(&instance.cipher_a_delta.0)};
    cl.0.cl_g().nupow_3a(mutref_gg, ref_c0_delta, ref_a);
    let gg_box = QFIBox(gg);

    // challenge: c = oracle(instance)
    let c = partdec_proof_challenge(instance);

    // z = a + cr (in Z)
    let c_mpz = MpzBox(big_to_mpz(c));
    let z = mpz_add_mul(&a_mpz, &c_mpz, &witness.sk_share);

    PartDecZkProof { rr: rr_box, gg: gg_box, z }
}

pub unsafe fn verify_partdec(instance: &PartDecInstance, nizk: &PartDecZkProof, cl: &CLBox) -> Result<(), ZkProofError> {

    let mut upper_bound = mpz_pow_2k(cl.0.encrypt_randomness_bound().nbits() + LAMBDA_BITS + LAMBDA_ST_BITS);
    mpz_add_assign(&mut upper_bound, &mpz_pow_2k(cl.0.encrypt_randomness_bound().nbits() + LAMBDA_BITS));

    //todo: enable this condition check, currrently it does not always work as bits for ski are not log(B)
    // z ∈ [0,(2^(λd) + 1)(2^(λ).B)]
    /*if nizk.z.0.lt(&Mpz::from_ulong(0).as_ref()) || nizk.z.0.gt(&upper_bound.0.as_ref()){
        return Err(ZkProofDLEqError::InvalidProof);
    }*/

    // (g^delta)^z =? R . ek^c
    let c = partdec_proof_challenge(instance);
    let c_mpz = MpzBox(big_to_mpz(c));
    let ref_c : cpp_core::Ref<Mpz> = unsafe {cpp_core::Ref::from_raw_ref(&c_mpz.0)};

    let ref_z : cpp_core::Ref<Mpz> = unsafe {cpp_core::Ref::from_raw_ref(&nizk.z.0)};
    let mut lhs = QFI::new_0a();
    let mutref_lhs: cpp_core::MutRef<QFI> = unsafe{cpp_core::MutRef::from_raw_ref(&mut lhs)};
    let ref_g_delta: cpp_core::Ref<QFI> = unsafe{cpp_core::Ref::from_raw_ref(&instance.g_delta.0)};
    cl.0.cl_g().nupow_3a(mutref_lhs, ref_g_delta, ref_z);

    let ref_rr: cpp_core::Ref<QFI> = unsafe{cpp_core::Ref::from_raw_ref(&nizk.rr.0)};
    let mut rhs = QFI::new_0a();
    let mutref_rhs: cpp_core::MutRef<QFI> = unsafe{cpp_core::MutRef::from_raw_ref(&mut rhs)};
    let ref_rhs: cpp_core::Ref<QFI> = unsafe{cpp_core::Ref::from_raw_ref(&rhs)};
    let ref_ek = instance.pk_share.0.elt();
    cl.0.cl_g().nupow_3a(mutref_rhs, ref_ek, ref_c);
    cl.0.cl_delta().nucomp(mutref_rhs, ref_rhs, ref_rr);

    if!(lhs == ref_rhs){
        return Err(ZkProofError::InvalidProof);
    }

    // (c0^delta)^z =? G . cpd^c
    let mut lhs = QFI::new_0a();
    let mutref_lhs: cpp_core::MutRef<QFI> = unsafe{cpp_core::MutRef::from_raw_ref(&mut lhs)};
    let ref_cipher_a: cpp_core::Ref<QFI> = unsafe{cpp_core::Ref::from_raw_ref(&instance.cipher_a_delta.0)};
    cl.0.cl_g().nupow_3a(mutref_lhs, ref_cipher_a, ref_z);

    let ref_gg: cpp_core::Ref<QFI> = unsafe{cpp_core::Ref::from_raw_ref(&nizk.gg.0)};
    let mut rhs = QFI::new_0a();
    let mutref_rhs: cpp_core::MutRef<QFI> = unsafe{cpp_core::MutRef::from_raw_ref(&mut rhs)};
    let ref_rhs: cpp_core::Ref<QFI> = unsafe{cpp_core::Ref::from_raw_ref(&rhs)};
    let ref_cpd: cpp_core::Ref<QFI> = unsafe{cpp_core::Ref::from_raw_ref(&instance.part_dec.0)};
    cl.0.cl_g().nupow_3a(mutref_rhs, ref_cpd, ref_c);
    cl.0.cl_delta().nucomp(mutref_rhs, ref_rhs, ref_gg);

    if!(lhs == ref_rhs){
        return Err(ZkProofError::InvalidProof);
    }

    Ok(())
}


#[cfg(test)]
mod partdec_proof_tests {
    use crate::config::Config;
    use crate::mpc::MPC;
    use crate::nizk_part_dec::{create_instance_partdec, verify_partdec};
    use crate::utils::{generate_cg_keys_centralized, get_rand_big};

    #[test]
    fn test_proof_gen_verify(){
        let config = Config{ num_nodes:3, threshold:2 };
        let (sk_shares, pk_shares, committee_pk) = unsafe { generate_cg_keys_centralized(&config) };

        let mpc = unsafe{MPC::new(0, &sk_shares.get(&0).unwrap(), &pk_shares, &committee_pk, &config)};

        let x_big = get_rand_big();
        let cipher_with_proof_x = unsafe { mpc.encrypt(&x_big, false) };
        let (partial_decrypt_share, nizk) = unsafe{mpc.partial_decrypt(&cipher_with_proof_x.ciphertext.clone())};
        let instance = unsafe{create_instance_partdec(&cipher_with_proof_x.ciphertext.clone(), pk_shares.get(&0).unwrap(), &partial_decrypt_share, &mpc.precomp_delta, &mpc.precomp_g_delta, &mpc.cl_config)};

        unsafe { verify_partdec(&instance, &nizk, &mpc.cl_config).expect("Failed to verify proof"); }

    }
}