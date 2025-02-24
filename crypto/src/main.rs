use miracl_core_bls12381::bls12381::big::BIG;
use crypto::nidkg_zk_share::{get_cgdkg_zk_share_g, prove_sharing, SharingInstance, SharingWitness, verify_sharing};
use crypto::polynomial::Polynomial;
use crypto::public_coefficients::PublicCoefficients;
use miracl_core_bls12381::bls12381::ecp::ECP;
use crypto::key_pop_zk::{PopZkInstance, verify_pop_zk};
use crypto::rng::RAND_ChaCha20;
use cpp_std::VectorOfUchar;
use bicycl::b_i_c_y_c_l::{Mpz, QFI, RandGen};
use crypto::cg_encryption::{encrypt_all, keygen};
use crypto::utils::get_cl;
use bicycl::{QFIBox, rust_vec_to_cpp};

const TOTAL_NODES: i32 = 100;
const THRESHOLD: i32 = 50; // >= THRESHOLD nodes required for reconstruction

fn main() {

    /*
    Step1: Each node generate their public-private key pair and share the public key and proof of correctness with other nodes
    Step2: Each node generates a random polynomial and creates a dealing with proofs of correct sharing and chunking and posts on SMR
    Step3: Each node verifies the posted dealings and uses the verified dealings to compute accumulated secret key shares
    Step4: Each node posts his public keys in g1 and g2 with a nizk proof of discrete log equality
    Step5: The nodes verify the posted public key shares of each node (using the nizk proof and pairing eq) and generate the threshold public keys in g1 and g2 using these shares
    */

    let seed = [4u8; 32];
    let seed_cpp = unsafe { rust_vec_to_cpp(seed.to_vec()) };
    let ref_seed: cpp_core::Ref<VectorOfUchar> = unsafe { cpp_core::Ref::from_raw_ref(&seed_cpp) };
    let seed_mpz = unsafe { Mpz::from_vector_of_uchar(ref_seed) };
    let ref_seed_mpz: cpp_core::Ref<Mpz> = unsafe{cpp_core::Ref::from_raw_ref(&seed_mpz)};
    let rng = &mut RAND_ChaCha20::new(seed);
    let mut rng_cpp = unsafe { RandGen::new_1a(ref_seed_mpz) };

    let c = get_cl();

    // Used to store encryption key pairs of each node i
    let mut sks = Vec::new();
    let mut pks = Vec::new();
    let associated_data = Vec::new();

    for _i in 0..TOTAL_NODES{
        let(sk,pk, pop) = keygen(&c, &mut rng_cpp, &associated_data);

        let ffi_gen_h = unsafe{bicycl::__ffi::ctr_bicycl_ffi_BICYCL_QFI_QFI2(
            cpp_core::CastInto::<cpp_core::Ref<QFI>>::cast_into(c.h())
                .as_raw_ptr(),
        )};

        let gen_h = unsafe{cpp_core::CppBox::from_raw(ffi_gen_h)}.expect("attempted to construct a null CppBox");

        let instance = PopZkInstance {
            gen: QFIBox(gen_h),
            public_key: pk.clone(),
            associated_data: associated_data.clone(),
        };

        verify_pop_zk(
            &instance,
            &pop,
            &c
        ).expect("Cannot verify Pop");

        sks.push(sk);
        pks.push(pk.clone());
    }

    //each node generates a random polynomial with THRESHOLD coefficients
    //i.e. >=THRESHOLD shares required for reconstruction
    let poly = Polynomial::random((THRESHOLD) as usize, rng);

    // Here we use a different generator h
    // This is done to prevent the key biasing attack.
    let pubpoly = PublicCoefficients::from_poly_g(&poly, &get_cgdkg_zk_share_g(&"cgdkg".to_string()));

    //a node generates n evaluations using his secret polynomial one for each of the n total nodes
    let mut evaluations: Vec<BIG> = Vec::new();
    for j in 0..TOTAL_NODES{
        evaluations.push(poly.evaluate_at(&BIG::new_int((j + 1) as isize)));
    }

    let (ciphers, r) = encrypt_all(&c, &mut rng_cpp, &pks, evaluations.clone());

    let mut g_r = unsafe{QFI::new_0a()};
    let ref_r: cpp_core::Ref<Mpz> = unsafe{cpp_core::Ref::from_raw_ref(&r.0)};
    let mutref_g_r: cpp_core::MutRef<QFI> = unsafe{cpp_core::MutRef::from_raw_ref(&mut g_r)};
    unsafe{ c.power_of_h(mutref_g_r, ref_r)};

    let aa = pubpoly.coefficients;

    let instance = SharingInstance {
        g1_gen: ECP::generator(),
        g: get_cgdkg_zk_share_g(&"cgdkg".to_string()),
        public_keys: pks,
        public_coefficients: aa,
        randomizer: QFIBox(g_r),
        ciphertexts: ciphers,
    };

    let witness = SharingWitness {
        scalar_r: r,
        scalars_m: evaluations.clone(),
    };

    let zk_share = prove_sharing(
        &instance,
        &witness,
        &c,
        rng,
        &mut rng_cpp);

    verify_sharing(
        &instance,
        &zk_share,
        &c
    ).expect("Failed to verify proof");

}