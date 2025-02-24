use std::collections::{BTreeMap, HashMap};
use crate::config::Config;
use crate::utils::{get_rand_big, get_rng, modmul_mpz, mpz_factorial, mpz_mul, mpz_mul_assign};
use std::ops::DerefMut;
use std::sync::{Arc, Mutex};
use bicycl::{CiphertextBox, CLBox, cpp_core, MpzBox, PublicKeyBox, QFIBox};
use bicycl::b_i_c_y_c_l::{CLHSMqk, Mpz, QFI};
use bicycl::b_i_c_y_c_l::utils::{CLHSMCipherTextOfCLHSMqk as CipherText};
use bicycl::cpp_core::{MutRef, Ref};
use crypto12381::scalar_bls12381::{curve_order, field_inv, field_mul};
use crypto12381::utils::{big_to_mpz, get_cl, mpz_to_big};
use miracl_core_bls12381::bls12381::big::BIG;
use rayon::prelude::*;
use crate::error::MPCError;
use crate::interpolate::interpolate_cg_partial_decryptions;
use crate::nizk_cipher_mul_scalar::{CipherMulWitness, create_instance_cipher_mul, prove_cipher_mul, verify_cipher_mul, ZkProofCipherMul};
use crate::nizk_enc::{create_instance_enc, EncWitness, prove_enc, verify_enc, ZkProofEnc};
use crate::nizk_part_dec::{create_instance_partdec, PartDecWitness, PartDecZkProof, prove_partdec, verify_partdec};

pub struct CiphertextWithProof {
    pub ciphertext: CiphertextBox,
    pub proof: Option<ZkProofEnc>,
}

pub struct ScaledCiphertextWithProof {
    pub ciphertext: CiphertextBox,
    pub proof: Option<ZkProofCipherMul>,
}

pub struct MPC{
    pub node_index: usize,
    pub decryption_key_share: MpzBox,
    pub encryption_key_shares: HashMap<usize, PublicKeyBox>,
    pub encryption_key: PublicKeyBox,
    pub config: Config,
    pub cl_config: CLBox,
    pub precomp_delta: MpzBox, //precomputation to reduce online cost
    pub precomp_delta_sq: MpzBox,
    pub precomp_g_delta: QFIBox,
    pub precomp_g_delta_sq: QFIBox,
}

impl MPC{
    pub unsafe fn new(
        node_index: usize,
        decryption_key_share: &MpzBox,
        encryption_key_shares: &HashMap<usize, PublicKeyBox>,
        encryption_key: &PublicKeyBox,
        config: &Config,
    ) -> Self {

        let cl = get_cl();
        let delta = mpz_factorial(config.num_nodes);
        let delta_sq = mpz_mul(&delta, &delta);

        let mut precomp_g_delta = QFI::new_0a();
        let mutref_qfi_precomp_g_delta: cpp_core::MutRef<QFI> = unsafe {cpp_core::MutRef::from_raw_ref(&mut precomp_g_delta)};
        cl.power_of_h(mutref_qfi_precomp_g_delta, &delta.0); /* precomp_g_delta = h^(delta) */

        let mut precomp_g_delta_sq = QFI::new_0a();
        let mutref_qfi_precomp_g_delta_sq: cpp_core::MutRef<QFI> = unsafe {cpp_core::MutRef::from_raw_ref(&mut precomp_g_delta_sq)};
        cl.power_of_h(mutref_qfi_precomp_g_delta_sq, &delta_sq.0); /* precomp_g_delta_sq = h^(delta^2) */

        MPC {
            node_index,
            decryption_key_share: decryption_key_share.clone(),
            encryption_key_shares: encryption_key_shares.clone(),
            encryption_key: encryption_key.clone(),
            config: config.clone(),
            cl_config: CLBox(cl),
            precomp_delta: delta.clone(),
            precomp_delta_sq: delta_sq.clone(),
            precomp_g_delta: QFIBox(precomp_g_delta),
            precomp_g_delta_sq: QFIBox(precomp_g_delta_sq),
        }
    }
    pub unsafe fn encrypt(&self, data: &BIG, is_proof_required: bool) -> CiphertextWithProof {

        let mut rng_cpp = get_rng();
        let ref_c: cpp_core::Ref<CLHSMqk> = unsafe {cpp_core::Ref::from_raw_ref(&self.cl_config.0)};
        let data_mpz = big_to_mpz(data.clone());
        let ref_mpz_data: cpp_core::Ref<Mpz> = cpp_core::Ref::from_raw_ref(&data_mpz);
        let r = MpzBox(Mpz::new_copy(&rng_cpp.random_mpz(self.cl_config.0.encrypt_randomness_bound())) );

        let mut c1 = QFI::new_0a();
        let mut c2 = QFI::new_0a();
        let ref_qfi_c1: cpp_core::Ref<QFI> = unsafe {cpp_core::Ref::from_raw_ref(&c1)};
        let mutref_qfi_c1: cpp_core::MutRef<QFI> = unsafe {cpp_core::MutRef::from_raw_ref(&mut c1)};
        let ref_qfi_c2: cpp_core::Ref<QFI> = unsafe {cpp_core::Ref::from_raw_ref(&c2)};
        let mutref_qfi_c2: cpp_core::MutRef<QFI> = unsafe {cpp_core::MutRef::from_raw_ref(&mut c2)};

        let ref_qfi_g_delta_sq: cpp_core::Ref<QFI> = unsafe {cpp_core::Ref::from_raw_ref(&self.precomp_g_delta_sq.0)};
        self.cl_config.0.cl_g().nupow_3a(mutref_qfi_c1, ref_qfi_g_delta_sq, &r.0); /* c1 = h^(r*delta^2) */

        let fm = self.cl_config.0.power_of_f(ref_mpz_data); /* fm = [q^2, q, ...]^m */
        let ref_qfi_fm: cpp_core::Ref<QFI> = unsafe {cpp_core::Ref::from_raw_ref(&fm)};
        self.encryption_key.0.exponentiation(ref_c, mutref_qfi_c2, &r.0);  /* pk^r */
        self.cl_config.0.cl_delta().nucomp(mutref_qfi_c2, ref_qfi_c2, ref_qfi_fm); /* c2 = f^m*pk^r */

        let cipher = CipherText::from_2_q_f_i(ref_qfi_c1, ref_qfi_c2);
        let mut cipher_with_proof = CiphertextWithProof{ ciphertext: CiphertextBox(cipher), proof: None };

        if is_proof_required{
            let instance = create_instance_enc(&cipher_with_proof.ciphertext, &self.encryption_key, &self.precomp_g_delta_sq) ;
            let witness = EncWitness{
                r: r,
                x: MpzBox(data_mpz),
            };

            let mut rng = get_rng();
            let nizk = prove_enc(&mut rng, &instance, &witness, &self.cl_config);
            cipher_with_proof.proof = Some(nizk);
        }

        return cipher_with_proof;
    }

    pub unsafe fn partial_decrypt(&self, cipher: &CiphertextBox) -> (QFIBox, PartDecZkProof) {
        let qfi_res = QFI::new_0a();
        let mut qfi_res_box = QFIBox(qfi_res);
        let mutref_qfi_res: cpp_core::MutRef<QFI> = unsafe{cpp_core::MutRef::from_raw_ref(&mut qfi_res_box.0)};
        let ref_qfi_c1: cpp_core::Ref<QFI> = unsafe{cpp_core::Ref::from_raw_ref(&*cipher.0.c1())};
        let sk_share_mpz = self.decryption_key_share.clone();

        let mut sk_delta = self.precomp_delta.clone();
        mpz_mul_assign(&mut sk_delta, &sk_share_mpz);
        let ref_mpz_sk_delta: cpp_core::Ref<Mpz> = unsafe{cpp_core::Ref::from_raw_ref(&sk_delta.0)};
        self.cl_config.0.cl_g().nupow_3a(mutref_qfi_res, ref_qfi_c1, ref_mpz_sk_delta);

        // proof of correct partial decryption
        let partdec_instance = create_instance_partdec(&cipher, &self.encryption_key_shares.get(&self.node_index).unwrap(), &qfi_res_box, &self.precomp_delta, &self.precomp_g_delta, &self.cl_config);
        let witness = PartDecWitness{
            sk_share: self.decryption_key_share.clone(),
        };

        let mut rng = get_rng();
        let partdec_nizk = unsafe { prove_partdec(&mut rng, &partdec_instance, &witness, &self.cl_config) };

        return (qfi_res_box, partdec_nizk);
    }

    pub unsafe fn final_decrypt(&self, cipher: &CiphertextBox, partial_decryptions: &BTreeMap<u64, (QFIBox, PartDecZkProof)>) -> Result<MpzBox, MPCError> {

        let node_ids: Vec<u64> = partial_decryptions.keys().cloned().collect();

        if node_ids.len() < self.config.threshold{
            return Err(MPCError::InsufficientShares{ current: node_ids.len(), required: self.config.threshold });
        }

        let partial_dec_shares = Arc::new(Mutex::new(Vec::new()));
        let threshold = self.config.threshold;
        let encryption_key_shares = &self.encryption_key_shares;
        let cipher = &cipher;

        node_ids.par_iter().for_each(|&node_id| {
            if let Some((part_dec_share, nizk)) = partial_decryptions.get(&node_id) {
                let instance = unsafe {
                    create_instance_partdec(
                        cipher,
                        encryption_key_shares.get(&(node_id as usize)).unwrap(),
                        part_dec_share,
                        &self.precomp_delta,
                        &self.precomp_g_delta,
                        &self.cl_config
                    )
                };
                if verify_partdec(&instance, &nizk, &self.cl_config).is_ok() {
                    let mut partial_dec_shares_lock = partial_dec_shares.lock().unwrap();
                    partial_dec_shares_lock.push((MpzBox(Mpz::from_ulong(node_id + 1)), part_dec_share.clone()));
                    if partial_dec_shares_lock.len() >= threshold {
                        return;
                    }
                }
            }
        });

        // Convert Arc<Mutex<Vec>> to Vec
        let mut partial_dec_shares: Vec<_> = Arc::try_unwrap(partial_dec_shares)
            .unwrap()
            .into_inner()
            .unwrap();

        if partial_dec_shares.len() < self.config.threshold{
            return Err(MPCError::InsufficientValidShares{ current: partial_dec_shares.len(), required: self.config.threshold });
        }

        partial_dec_shares = partial_dec_shares.into_iter().take(threshold).collect();

        if let Ok(denom) = interpolate_cg_partial_decryptions(partial_dec_shares.as_slice(), &self.cl_config.0, &self.precomp_delta){

            let mut qfi_c2_delta_sq = QFI::new_0a();
            let ref_qfi_c2_delta_sq: cpp_core::Ref<QFI> = unsafe{cpp_core::Ref::from_raw_ref(&qfi_c2_delta_sq)};
            let mutref_qfi_c2_delta_sq: cpp_core::MutRef<QFI> = unsafe{cpp_core::MutRef::from_raw_ref(&mut qfi_c2_delta_sq)};

            let mut delta_sq = self.precomp_delta_sq.clone();
            let ref_mpz_delta_sq: cpp_core::Ref<Mpz> = unsafe{cpp_core::Ref::from_raw_ref(&delta_sq.0)};
            let c2 = cipher.0.c2();

            self.cl_config.0.cl_g().nupow_3a(mutref_qfi_c2_delta_sq, c2, ref_mpz_delta_sq);

            //result = c2^(delta^2)/denom
            let ref_qfi_denom: cpp_core::Ref<QFI> = unsafe{cpp_core::Ref::from_raw_ref(&denom.0)};
            let mut qfi_result = QFI::new_0a();
            let ref_qfi_result: cpp_core::Ref<QFI> = unsafe{cpp_core::Ref::from_raw_ref(&qfi_result)};
            let mutref_qfi_result: cpp_core::MutRef<QFI> = unsafe{cpp_core::MutRef::from_raw_ref(&mut qfi_result)};
            self.cl_config.0.cl_delta().nucompinv(mutref_qfi_result, ref_qfi_c2_delta_sq, ref_qfi_denom);

            // final_output = Dlog(result)/delta^2 mod q
            let curve_order_mpz = big_to_mpz(curve_order());
            let data = self.cl_config.0.dlog_in_f(ref_qfi_result);
            let data_mpz_box = MpzBox(data);

            let delta_sq_inv = Mpz::new();
            let mut delta_sq_inv_mpzbox = MpzBox(delta_sq_inv);
            let mutref_delta_sq_inv: MutRef<Mpz> = unsafe{MutRef::from_raw_ref(&mut delta_sq_inv_mpzbox.0)};

            Mpz::mod_inverse(mutref_delta_sq_inv, &delta_sq.0, &curve_order_mpz);
            let out = modmul_mpz(&delta_sq_inv_mpzbox, &data_mpz_box);

            return Ok(out);

        }
        else {
            return Err(MPCError::InterpolationError);
        }

    }

    pub unsafe fn neg_cipher(cipher: &CiphertextBox) -> CiphertextBox {
        let mut c1_qfi = unsafe { QFI::new_copy(cipher.0.c1()) };
        unsafe { c1_qfi.neg(); }
        let ref_c1: cpp_core::Ref<QFI> = unsafe {cpp_core::Ref::from_raw_ref(&c1_qfi)};
        let mut c2_qfi = unsafe { QFI::new_copy(cipher.0.c2()) };
        unsafe { c2_qfi.neg(); }
        let ref_c2: cpp_core::Ref<QFI> = unsafe {cpp_core::Ref::from_raw_ref(&c2_qfi)};
        let cipher_neg = unsafe { CipherText::from_2_q_f_i(ref_c1, ref_c2) };
        return CiphertextBox(cipher_neg);
    }

    pub unsafe fn add_ciphers(&self, cipher1: &CiphertextBox, cipher2: &CiphertextBox) -> CiphertextBox {
        let ref_cipher1: cpp_core::Ref<CipherText> = unsafe {cpp_core::Ref::from_raw_ref(&cipher1.0)};
        let ref_cipher2: cpp_core::Ref<CipherText> = unsafe {cpp_core::Ref::from_raw_ref(&cipher2.0)};
        let result = self.cl_config.0.add_ciphertexts_c_l_h_s_m_qk2_c_l_h_s_m_cipher_text_of_c_l_h_s_mqk(ref_cipher1, ref_cipher2);
        return CiphertextBox(result);
    }

    pub unsafe fn subtract_ciphers(&self, cipher1: &CiphertextBox, cipher2: &CiphertextBox) -> CiphertextBox {
        let neg_cipher2 = MPC::neg_cipher(cipher2);
        self.add_ciphers(cipher1, &neg_cipher2)
    }

    pub unsafe fn add_cleartext_to_cipher(&self, cipher: &CiphertextBox, mpz: &MpzBox) -> CiphertextBox {
        let mut c2_result = QFI::new_0a();
        let mutref_c2_result: cpp_core::MutRef<QFI> = unsafe {cpp_core::MutRef::from_raw_ref(&mut c2_result)};
        let ref_c2_result: cpp_core::Ref<QFI> = unsafe {cpp_core::Ref::from_raw_ref(&c2_result)};
        let c2_qfi = unsafe { QFI::new_copy(cipher.0.c2()) };
        let ref_c2: cpp_core::Ref<QFI> = unsafe {cpp_core::Ref::from_raw_ref(&c2_qfi)};
        let f_mpz = self.cl_config.0.power_of_f(&mpz.0);
        let ref_f_mpz: cpp_core::Ref<QFI> = unsafe {cpp_core::Ref::from_raw_ref(&f_mpz)};
        self.cl_config.0.cl_delta().nucomp(mutref_c2_result, ref_c2, ref_f_mpz);

        let cipher_result = CipherText::from_2_q_f_i(cipher.0.c1(), ref_c2_result);
        return CiphertextBox(cipher_result);
    }

    pub unsafe fn scale_cipher(&self, cipher: &CiphertextBox, scalar: &MpzBox) -> CiphertextBox {
        let ref_cipher: cpp_core::Ref<CipherText> = unsafe {cpp_core::Ref::from_raw_ref(&cipher.0)};
        let result = self.cl_config.0.scal_ciphertexts_c_l_h_s_m_mqk_c_l_h_s_m_cipher_text_of_c_l_h_s_mqk_mpz(ref_cipher,&scalar.0);
        return CiphertextBox(result);
    }

    pub unsafe fn scale_cipher_randomized(&self, cipher: &CiphertextBox, scalar: &MpzBox, is_proof_required: bool) -> ScaledCiphertextWithProof {
        let scaled_cipher = self.scale_cipher(&cipher, &scalar);
        let ref_qfi_scaled_cipher_c1 = scaled_cipher.0.c1();
        let ref_qfi_scaled_cipher_c2 = scaled_cipher.0.c2();

        let mut rng_cpp = get_rng();
        let ref_c: cpp_core::Ref<CLHSMqk> = unsafe {cpp_core::Ref::from_raw_ref(&self.cl_config.0)};
        let r = unsafe { MpzBox(Mpz::new_copy(&rng_cpp.random_mpz(self.cl_config.0.encrypt_randomness_bound())) )};
        let mut delta_sq_r = self.precomp_delta_sq.clone();
        mpz_mul_assign(&mut delta_sq_r, &r);

        let mut c1 = QFI::new_0a();
        let mut c2 = QFI::new_0a();
        let ref_qfi_c1: cpp_core::Ref<QFI> = unsafe {cpp_core::Ref::from_raw_ref(&c1)};
        let mutref_qfi_c1: cpp_core::MutRef<QFI> = unsafe {cpp_core::MutRef::from_raw_ref(&mut c1)};
        let ref_qfi_c2: cpp_core::Ref<QFI> = unsafe {cpp_core::Ref::from_raw_ref(&c2)};
        let mutref_qfi_c2: cpp_core::MutRef<QFI> = unsafe {cpp_core::MutRef::from_raw_ref(&mut c2)};

        self.cl_config.0.power_of_h(mutref_qfi_c1, &delta_sq_r.0); /* c1 = h^(r*delta^2) */
        self.encryption_key.0.exponentiation(ref_c, mutref_qfi_c2, &r.0);  /* pk^r */
        self.cl_config.0.cl_g().nucomp(mutref_qfi_c1, ref_qfi_c1, ref_qfi_scaled_cipher_c1);
        self.cl_config.0.cl_delta().nucomp(mutref_qfi_c2, ref_qfi_c2, ref_qfi_scaled_cipher_c2);

        let cipher_scaled_randomized = CipherText::from_2_q_f_i(ref_qfi_c1, ref_qfi_c2);
        let mut cipher_with_proof = ScaledCiphertextWithProof{ ciphertext: CiphertextBox(cipher_scaled_randomized), proof: None };

        if is_proof_required{
            let instance = unsafe { create_instance_cipher_mul(&cipher, &cipher_with_proof.ciphertext, &self.encryption_key, &self.precomp_g_delta_sq) };
            let witness = CipherMulWitness{
                r: r,
                x: scalar.clone(),
            };

            let mut rng = get_rng();
            let nizk = unsafe { prove_cipher_mul(&mut rng, &instance, &witness, &self.cl_config) };
            cipher_with_proof.proof = Some(nizk);
        }

        return cipher_with_proof;
    }

    // returns Enc(a_share_i), encryption nizk
    pub unsafe fn beaver_offline_step_one(&self) -> CiphertextWithProof {
        let a_share = get_rand_big();
        let cipher_a_share_with_proof = self.encrypt(&a_share, true);
        return cipher_a_share_with_proof;
    }

    // computes Sum (Enc (a_share_i)) = Enc(a)
    // returns (Enc(a), Enc(b_share_i), Enc(c_share_i))
    pub unsafe fn beaver_offline_step_two(&self, cipher_a_shares: &Vec<CiphertextWithProof>) -> Result<(CiphertextBox, CiphertextWithProof, ScaledCiphertextWithProof), MPCError> {

        if cipher_a_shares.len() < self.config.threshold{
            return Err(MPCError::InsufficientShares{ current: cipher_a_shares.len(), required: self.config.threshold });
        }

        let verified_cipher_a_shares: Vec<_> = cipher_a_shares.par_iter()
            .filter(|cipher_with_proof| {
                if let Some(proof) = &cipher_with_proof.proof {
                    let instance = create_instance_enc(&cipher_with_proof.ciphertext, &self.encryption_key, &self.precomp_g_delta_sq);
                    verify_enc(&instance, proof, &self.cl_config).is_ok()
                } else {
                    false
                }
            })
            .map(|cipher_with_proof| cipher_with_proof.ciphertext.clone())
            .collect();

        if verified_cipher_a_shares.len() == 0 || verified_cipher_a_shares.len() < self.config.threshold{
            return Err(MPCError::InsufficientShares{ current: verified_cipher_a_shares.len(), required: self.config.threshold });
        }

        let mut cipher_a_result = verified_cipher_a_shares[0].clone();
        for i in 1..verified_cipher_a_shares.len(){
            cipher_a_result = self.add_ciphers(&cipher_a_result, &verified_cipher_a_shares[i]);
        }

        let b_share = get_rand_big();
        let b_mpz = MpzBox(big_to_mpz(b_share));
        let cipher_with_proof_b_share = self.encrypt(&b_share, true);
        let cipher_with_proof_c_share = self.scale_cipher_randomized(&cipher_a_result.clone(), &b_mpz, true);

        return Ok((cipher_a_result, cipher_with_proof_b_share, cipher_with_proof_c_share));
    }

    // returns (Enc(b), Enc(c) = Enc(a.b))
    pub unsafe fn beaver_offline_step_three(&self, cipher_a: &CiphertextBox, cipher_b_shares: &Vec<CiphertextWithProof>, cipher_c_shares: &Vec<ScaledCiphertextWithProof>) -> Result<(CiphertextBox, CiphertextBox), MPCError> {

        if cipher_b_shares.len() < self.config.threshold || cipher_c_shares.len() < self.config.threshold{
            return Err(MPCError::InsufficientShares{ current: cipher_b_shares.len(), required: self.config.threshold });
        }

        let verified_cipher_b_shares: Vec<_> = cipher_b_shares.par_iter()
            .filter(|cipher_with_proof| {
                if let Some(proof) = &cipher_with_proof.proof {
                    let instance = create_instance_enc(&cipher_with_proof.ciphertext, &self.encryption_key, &self.precomp_g_delta_sq);
                    verify_enc(&instance, proof, &self.cl_config).is_ok()
                } else {
                    false
                }
            })
            .map(|cipher_with_proof| cipher_with_proof.ciphertext.clone())
            .collect();

        if verified_cipher_b_shares.len() == 0 || verified_cipher_b_shares.len() < self.config.threshold{
            return Err(MPCError::InsufficientShares{ current: cipher_b_shares.len(), required: self.config.threshold });
        }

        let verified_cipher_c_share: Vec<_> = cipher_c_shares.par_iter()
            .filter(|cipher_with_proof| {
                if let Some(proof) = &cipher_with_proof.proof {
                    let instance = create_instance_cipher_mul(&cipher_a, &cipher_with_proof.ciphertext, &self.encryption_key, &self.precomp_g_delta_sq);
                    verify_cipher_mul(&instance, proof, &self.cl_config).is_ok()
                } else {
                    false
                }
            })
            .map(|cipher_with_proof| cipher_with_proof.ciphertext.clone())
            .collect();

        if verified_cipher_c_share.len() == 0 || verified_cipher_c_share.len() < self.config.threshold{
            return Err(MPCError::InsufficientShares{ current: cipher_c_shares.len(), required: self.config.threshold });
        }

        let mut cipher_result_b = verified_cipher_b_shares[0].clone();
        for i in 1..verified_cipher_b_shares.len(){
            cipher_result_b = self.add_ciphers(&cipher_result_b, &verified_cipher_b_shares[i]);
        }

        let mut cipher_result_c = verified_cipher_c_share[0].clone();
        for i in 1..verified_cipher_c_share.len(){
            cipher_result_c = self.add_ciphers(&cipher_result_c, &verified_cipher_c_share[i]);
        }

        return Ok((cipher_result_b, cipher_result_c));
    }

}

#[cfg(test)]
mod mpc_tests {
    use std::collections::{BTreeMap, HashMap};
    use bicycl::{MpzBox, QFIBox};
    use crypto12381::scalar_bls12381::{field_add, field_eq, field_mul, field_neg, field_sub};
    use crate::config::Config;
    use crate::mpc::MPC;
    use crate::utils::generate_cg_keys_centralized;
    use super::*;

    fn init_setup(num_nodes: usize, threshold: usize ) -> (Config, HashMap<usize, MpzBox>, HashMap<usize, PublicKeyBox>, PublicKeyBox) {
        let config = Config{ num_nodes, threshold };
        let (sk_shares, pk_shares, committee_pk) = unsafe { generate_cg_keys_centralized(&config) };

        return (config, sk_shares, pk_shares, committee_pk);
    }

    // only for testing purposes
    fn thresh_decrypt_centralized(config: &Config, sk_shares: &HashMap<usize, MpzBox>,
                                  pk_shares: &HashMap<usize, PublicKeyBox>, committee_pk: &PublicKeyBox,
                                  cipher: &CiphertextBox) -> MpzBox{
        let mpc = unsafe{MPC::new(0, &sk_shares.get(&0).unwrap(), &pk_shares, &committee_pk, &config)};

        //threshold decrypt
        let mut partial_decrypt_shares: BTreeMap<u64, (QFIBox, PartDecZkProof)> = BTreeMap::new();
        for i in 0..config.threshold{
            let mpc = unsafe{MPC::new(i, &sk_shares.get(&i).unwrap(), &pk_shares, &committee_pk, &config)};

            let (partial_decrypt_share, proof) = unsafe{mpc.partial_decrypt(&cipher)};
            partial_decrypt_shares.insert(i as u64, (partial_decrypt_share,proof));
        }

        let result = unsafe { mpc.final_decrypt(&cipher, &partial_decrypt_shares) }.unwrap();
        return result;
    }

    // only for testing purposes
    fn generate_beaver_triple_centralized() -> (BIG, BIG, BIG) {
        let a = get_rand_big();
        let b = get_rand_big();
        let c = field_mul(&a, &b);
        return (a,b,c);
    }

    #[test]
    fn test_encrypt_and_thresh_decrypt(){
        let (config, sk_shares, pk_shares, committee_pk) = init_setup(3, 2 );
        let mpc = unsafe{MPC::new(0, &sk_shares.get(&0).unwrap(), &pk_shares, &committee_pk, &config)};

        let x_big = get_rand_big();
        let cipher_with_proof = unsafe { mpc.encrypt(&x_big, false) };
        let mut cleartext = thresh_decrypt_centralized(&config, &sk_shares, &pk_shares, &committee_pk, &cipher_with_proof.ciphertext);
        let cleartext_big = unsafe { mpz_to_big(cleartext.0.deref_mut()) };
        assert!(field_eq(&cleartext_big, &x_big));
    }

    #[test]
    fn test_cipher_addition() {
        let (config, sk_shares, pk_shares, committee_pk) = init_setup(3, 2 );
        let mpc = unsafe{MPC::new(0, &sk_shares.get(&0).unwrap(), &pk_shares, &committee_pk, &config)};
        for _i in 0..10{
            let x_big = get_rand_big();
            let cipher_with_proof_x = unsafe { mpc.encrypt(&x_big, false) };
            let y_big = get_rand_big();
            let cipher_with_proof_y = unsafe { mpc.encrypt(&y_big, false) };
            let result_cipher = unsafe { mpc.add_ciphers(&cipher_with_proof_x.ciphertext, &cipher_with_proof_y.ciphertext)};
            let mut result_cleartext = thresh_decrypt_centralized(&config, &sk_shares, &pk_shares, &committee_pk, &result_cipher);
            let result_cleartext_big = unsafe { mpz_to_big(result_cleartext.0.deref_mut()) };
            let x_add_y = field_add(&x_big, &y_big);
            assert!(field_eq(&x_add_y, &result_cleartext_big));
        }
    }

    #[test]
    fn test_cipher_subtraction() {
        let (config, sk_shares, pk_shares, committee_pk) = init_setup(3, 2 );
        let mpc = unsafe{MPC::new(0, &sk_shares.get(&0).unwrap(), &pk_shares, &committee_pk, &config)};
        for _i in 0..10{
            let x_big = get_rand_big();
            let cipher_with_proof_x = unsafe { mpc.encrypt(&x_big, false) };
            let y_big = get_rand_big();
            let cipher_with_proof_y = unsafe { mpc.encrypt(&y_big, false) };
            let result_cipher = unsafe { mpc.subtract_ciphers(&cipher_with_proof_x.ciphertext, &cipher_with_proof_y.ciphertext)};
            let mut result_cleartext = thresh_decrypt_centralized(&config, &sk_shares, &pk_shares, &committee_pk, &result_cipher);
            let result_cleartext_big = unsafe { mpz_to_big(result_cleartext.0.deref_mut()) };
            let x_sub_y = field_sub(&x_big, &y_big);
            assert!(field_eq(&x_sub_y, &result_cleartext_big));
        }
    }

    #[test]
    fn test_cipher_negation() {
        let (config, sk_shares, pk_shares, committee_pk) = init_setup(3, 2 );
        let mpc = unsafe{MPC::new(0, &sk_shares.get(&0).unwrap(), &pk_shares, &committee_pk, &config)};
        for _i in 0..10{
            let x_big = get_rand_big();
            let cipher_with_proof_x = unsafe { mpc.encrypt(&x_big, false) };
            let result_cipher = unsafe { MPC::neg_cipher(&cipher_with_proof_x.ciphertext)};
            let mut result_cleartext = thresh_decrypt_centralized(&config, &sk_shares, &pk_shares, &committee_pk, &result_cipher);
            let result_cleartext_big = unsafe { mpz_to_big(result_cleartext.0.deref_mut()) };
            let neg_x = field_neg(&x_big);
            assert!(field_eq(&neg_x, &result_cleartext_big));
        }
    }

    #[test]
    fn test_cipher_addition_with_cleartext() {
        let (config, sk_shares, pk_shares, committee_pk) = init_setup(3, 2 );
        let mpc = unsafe{MPC::new(0, &sk_shares.get(&0).unwrap(), &pk_shares, &committee_pk, &config)};
        for _i in 0..10{
            let x_big = get_rand_big();
            let cipher_with_proof_x = unsafe { mpc.encrypt(&x_big, false) };
            let y_big = get_rand_big();
            let y_mpz = MpzBox(unsafe{big_to_mpz(y_big)});
            let result_cipher = unsafe { mpc.add_cleartext_to_cipher(&cipher_with_proof_x.ciphertext, &y_mpz)};
            let mut result_cleartext = thresh_decrypt_centralized(&config, &sk_shares, &pk_shares, &committee_pk, &result_cipher);
            let result_cleartext_big = unsafe { mpz_to_big(result_cleartext.0.deref_mut()) };
            let x_add_y = field_add(&x_big, &y_big);
            assert!(field_eq(&x_add_y, &result_cleartext_big));

        }
    }

    #[test]
    fn test_cipher_scalar_multiplication() {
        let (config, sk_shares, pk_shares, committee_pk) = init_setup(3, 2 );
        let mpc = unsafe{MPC::new(0, &sk_shares.get(&0).unwrap(), &pk_shares, &committee_pk, &config)};
        for _i in 0..10{
            let x_big = get_rand_big();
            let cipher_with_proof_x = unsafe { mpc.encrypt(&x_big, false) };
            let y_big = get_rand_big();
            let y_mpz = unsafe { MpzBox(big_to_mpz(y_big)) };
            let result_cipher = unsafe { mpc.scale_cipher(&cipher_with_proof_x.ciphertext, &y_mpz)};
            let mut result_cleartext = thresh_decrypt_centralized(&config, &sk_shares, &pk_shares, &committee_pk, &result_cipher);
            let result_cleartext_big = unsafe { mpz_to_big(result_cleartext.0.deref_mut()) };
            let x_mul_y = field_mul(&x_big, &y_big);
            assert!(field_eq(&x_mul_y, &result_cleartext_big));
        }
    }

    #[test]
    fn test_cipher_scalar_multiplication_randomized() {
        let (config, sk_shares, pk_shares, committee_pk) = init_setup(3, 2 );
        let mpc = unsafe{MPC::new(0, &sk_shares.get(&0).unwrap(), &pk_shares, &committee_pk, &config)};
        for _i in 0..10{
            let x_big = get_rand_big();
            let cipher_with_proof_x = unsafe { mpc.encrypt(&x_big, false) };
            let y_big = get_rand_big();
            let y_mpz = unsafe { MpzBox(big_to_mpz(y_big)) };
            let result_cipher = unsafe { mpc.scale_cipher_randomized(&cipher_with_proof_x.ciphertext, &y_mpz, false)};
            let mut result_cleartext = thresh_decrypt_centralized(&config, &sk_shares, &pk_shares, &committee_pk, &result_cipher.ciphertext);
            let result_cleartext_big = unsafe { mpz_to_big(result_cleartext.0.deref_mut()) };
            let x_mul_y = field_mul(&x_big, &y_big);
            assert!(field_eq(&x_mul_y, &result_cleartext_big));
        }
    }

    #[test]
    fn test_beaver_triple_gen() {
        let (config, sk_shares, pk_shares, committee_pk) = init_setup(4, 3 );
        let mut node_mpc_configs = Vec::new();
        let mut cipher_a_shares = Vec::new();
        let mut cipher_b_shares = Vec::new();
        let mut cipher_c_shares = Vec::new();
        let mut cipher_a = CiphertextBox(unsafe { CipherText::new() });
        for i in 0..config.threshold{
            let mpc = unsafe{MPC::new(i, &sk_shares.get(&i).unwrap(), &pk_shares, &committee_pk, &config)};
            node_mpc_configs.push(mpc);
        }
        for i in 0..config.threshold{
            let node_config_mpc = node_mpc_configs.get(i).unwrap();
            let cipher_a_share = unsafe{node_config_mpc.beaver_offline_step_one()};
            cipher_a_shares.push(cipher_a_share);
        }
        for i in 0..config.threshold{
            let node_config_mpc = node_mpc_configs.get(i).unwrap();
            let (a_cipher, cipher_b_share_i, cipher_c_share_i) = unsafe { node_config_mpc.beaver_offline_step_two(&cipher_a_shares) }.expect("beaver triples generation failed");
            if i ==0 {
                cipher_a = a_cipher;
            }
            cipher_b_shares.push(cipher_b_share_i);
            cipher_c_shares.push(cipher_c_share_i);
        }
        let node_0_config = node_mpc_configs.get(0).unwrap();
        let (cipher_b, cipher_c) = unsafe { node_0_config.beaver_offline_step_three(&cipher_a, &cipher_b_shares, &cipher_c_shares) }.expect("beaver triples generation failed");

        let mut a = thresh_decrypt_centralized(&config, &sk_shares, &pk_shares, &committee_pk, &cipher_a);
        let mut b = thresh_decrypt_centralized(&config, &sk_shares, &pk_shares, &committee_pk, &cipher_b);
        let mut c = thresh_decrypt_centralized(&config, &sk_shares, &pk_shares, &committee_pk, &cipher_c);

        let a_b = field_mul(&unsafe{mpz_to_big(a.0.deref_mut())} , &unsafe{mpz_to_big(b.0.deref_mut())} );
        let result_c = unsafe { mpz_to_big(c.0.deref_mut()) };
        assert!(field_eq(&a_b, &result_c));
    }

    #[test]
    fn test_cipher_multiplication() {
        let (config, sk_shares, pk_shares, committee_pk) = init_setup(3, 2);
        let mpc = unsafe{MPC::new(0, &sk_shares.get(&0).unwrap(), &pk_shares, &committee_pk, &config)};
        for _i in 0..10 {
            let x_big = get_rand_big();
            let cipher_with_proof_x = unsafe { mpc.encrypt(&x_big, false) };
            let y_big = get_rand_big();
            let cipher_with_proof_y = unsafe { mpc.encrypt(&y_big, false) };

            //generating beaver_triples centralized for testing
            //in actual protocols, these should be generated in a distributed manner.
            let (a, b, c) = generate_beaver_triple_centralized();
            let cipher_with_proof_a = unsafe { mpc.encrypt(&a, false) };
            let cipher_with_proof_b = unsafe { mpc.encrypt(&b, false) };
            let cipher_with_proof_c = unsafe { mpc.encrypt(&c, false) };

            let cipher_x_min_a = unsafe { mpc.subtract_ciphers(&cipher_with_proof_x.ciphertext, &cipher_with_proof_a.ciphertext) };
            let cipher_y_min_b = unsafe { mpc.subtract_ciphers(&cipher_with_proof_y.ciphertext, &cipher_with_proof_b.ciphertext) };

            let x_min_a = thresh_decrypt_centralized(&config, &sk_shares, &pk_shares, &committee_pk, &cipher_x_min_a);
            let y_min_b = thresh_decrypt_centralized(&config, &sk_shares, &pk_shares, &committee_pk, &cipher_y_min_b);

            let cipherb_xmina = unsafe { mpc.scale_cipher(&cipher_with_proof_b.ciphertext, &x_min_a) };
            let ciphera_yminb = unsafe { mpc.scale_cipher(&cipher_with_proof_a.ciphertext, &y_min_b) };

            let x_min_a_product_y_min_b = unsafe { mpz_mul(&x_min_a, &y_min_b) };

            let mut cipher_result = unsafe { mpc.add_ciphers(&ciphera_yminb, &cipherb_xmina) };
            cipher_result = unsafe { mpc.add_ciphers(&cipher_result, &cipher_with_proof_c.ciphertext) };
            cipher_result = unsafe { mpc.add_cleartext_to_cipher(&cipher_result, &x_min_a_product_y_min_b) };

            let mut result_xy = thresh_decrypt_centralized(&config, &sk_shares, &pk_shares, &committee_pk, &cipher_result);

            let result_cleartext_big = unsafe { mpz_to_big(result_xy.0.deref_mut()) };
            let x_mul_y = field_mul(&x_big, &y_big);
            assert!(field_eq(&x_mul_y, &result_cleartext_big));
        }
    }

}
