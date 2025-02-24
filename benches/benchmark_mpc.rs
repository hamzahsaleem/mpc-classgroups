use std::collections::{BTreeMap, HashMap};
use std::hint::black_box;
use bicycl::{CiphertextBox, MpzBox, PublicKeyBox, QFIBox};
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use crypto12381::utils::{big_to_mpz};
use supra_mpc::config::Config;
use supra_mpc::mpc::MPC;
use supra_mpc::utils::{generate_cg_keys_centralized, get_rand_big, mpz_mul};
use bicycl::b_i_c_y_c_l::utils::{CLHSMCipherTextOfCLHSMqk as CipherText};
use supra_mpc::nizk_part_dec::PartDecZkProof;

fn init_setup(num_nodes: usize, threshold: usize ) -> (Config, HashMap<usize, MpzBox>, HashMap<usize, PublicKeyBox>, PublicKeyBox) {
    let config = Config{ num_nodes, threshold };
    let (sk_shares, pk_shares, committee_pk) = unsafe { generate_cg_keys_centralized(&config) };

    return (config, sk_shares, pk_shares, committee_pk);
}

fn benchmark_config(c: &mut Criterion) {

    // Create a benchmark group
    let mut group = c.benchmark_group("Supra MPC");
    // Set the sample size for benchmarking group
    group.sample_size(10);

    let configs = vec![
        Config { num_nodes: 50, threshold: 25 },
        Config { num_nodes: 100, threshold: 50 },
        Config { num_nodes: 150, threshold: 75 },
        Config { num_nodes: 200, threshold: 100 },
    ];

    // Benchmarking MPC computation cost for various operations
    for config in &configs{

        let (config, sk_shares, pk_shares, committee_pk) = init_setup(config.num_nodes, config.threshold );

        let mpc = unsafe{MPC::new(0, &sk_shares.get(&0).unwrap(), &pk_shares, &committee_pk, &config)};

        let x_big = get_rand_big();
        let cipher_with_proof_x = unsafe { mpc.encrypt(&x_big, false) };
        let y_big = get_rand_big();
        let cipher_with_proof_y = unsafe { mpc.encrypt(&y_big, false) };
        let z_big = get_rand_big();
        let z_mpz = MpzBox(unsafe{big_to_mpz(z_big)});

        group.bench_with_input(BenchmarkId::new("MPC: Encryption", format!("n: {} t: {}", config.num_nodes, config.threshold)), &config, |b, _cfg| {
            b.iter(|| {
                let cipher_with_proof_x = unsafe { mpc.encrypt(&x_big, false) };
                black_box(cipher_with_proof_x);
            });
        });

        group.bench_with_input(BenchmarkId::new("MPC: Encryption with Proof", format!("n: {} t: {}", config.num_nodes, config.threshold)), &config, |b, _cfg| {
            b.iter(|| {
                let cipher_with_proof_x = unsafe { mpc.encrypt(&x_big, true) };
                black_box(cipher_with_proof_x);
            });
        });

        group.bench_with_input(BenchmarkId::new("MPC: Ciphertext Addition", format!("n: {} t: {}", config.num_nodes, config.threshold)), &config, |b, _cfg| {
            b.iter(|| {
                let result_cipher = unsafe { mpc.add_ciphers(&cipher_with_proof_x.ciphertext, &cipher_with_proof_y.ciphertext)};
                black_box(result_cipher);
            });
        });

        group.bench_with_input(BenchmarkId::new("MPC: Ciphertext Addition with Plaintext", format!("n: {} t: {}", config.num_nodes, config.threshold)), &config, |b, _cfg| {
            b.iter(|| {
                let result_cipher = unsafe { mpc.add_cleartext_to_cipher(&cipher_with_proof_x.ciphertext, &z_mpz)};
                black_box(result_cipher);
            });
        });

        group.bench_with_input(BenchmarkId::new("MPC: Ciphertext Multiplication with Plaintext", format!("n: {} t: {}", config.num_nodes, config.threshold)), &config, |b, _cfg| {
            b.iter(|| {
                let result_cipher = unsafe { mpc.scale_cipher(&cipher_with_proof_x.ciphertext, &z_mpz)};
                black_box(result_cipher);
            });
        });

        group.bench_with_input(BenchmarkId::new("MPC: Ciphertext Multiplication with Plaintext Randomized", format!("n: {} t: {}", config.num_nodes, config.threshold)), &config, |b, _cfg| {
            b.iter(|| {
                let result_cipher = unsafe { mpc.scale_cipher_randomized(&cipher_with_proof_x.ciphertext, &z_mpz, false)};
                black_box(result_cipher);
            });
        });

        group.bench_with_input(BenchmarkId::new("MPC: Ciphertext Multiplication with Plaintext Randomized with Proof", format!("n: {} t: {}", config.num_nodes, config.threshold)), &config, |b, _cfg| {
            b.iter(|| {
                let result_cipher = unsafe { mpc.scale_cipher_randomized(&cipher_with_proof_x.ciphertext, &z_mpz, true)};
                black_box(result_cipher);
            });
        });

        let mut node_mpc_configs = Vec::new();
        let mut cipher_a_shares = Vec::new();
        let mut cipher_b_shares = Vec::new();
        let mut cipher_c_shares = Vec::new();
        let mut cipher_a = CiphertextBox(unsafe { CipherText::new() });
        let mut cipher_b = CiphertextBox(unsafe { CipherText::new() });
        let mut cipher_c = CiphertextBox(unsafe { CipherText::new() });
        for i in 0..config.threshold{
            let mpc_config = unsafe{MPC::new(i, &sk_shares.get(&i).unwrap(), &pk_shares, &committee_pk, &config)};
            node_mpc_configs.push(mpc_config);
        }

        //Beaver Triple Gen Step 1
        for i in 0..config.threshold{
            let node_config_mpc = node_mpc_configs.get(i).unwrap();
            let cipher_a_share = unsafe{node_config_mpc.beaver_offline_step_one()};
            cipher_a_shares.push(cipher_a_share);
        }

        //Beaver Triple Gen Step 2
        for i in 0..config.threshold{
            let node_config_mpc = node_mpc_configs.get(i).unwrap();
            let (a_cipher, cipher_b_share_i, cipher_c_share_i) = unsafe { node_config_mpc.beaver_offline_step_two(&cipher_a_shares) }.expect("beaver triples generation failed");
            if i==0{
                cipher_a = a_cipher;
            }
            cipher_b_shares.push(cipher_b_share_i);
            cipher_c_shares.push(cipher_c_share_i);
        }

        //Beaver Triple Gen Step 3
        let node_0_config = node_mpc_configs.get(0).unwrap();
        (cipher_b, cipher_c) = unsafe { node_0_config.beaver_offline_step_three(&cipher_a, &cipher_b_shares, &cipher_c_shares) }.expect("beaver triples generation failed");

        group.bench_with_input(BenchmarkId::new("MPC: Beaver Triple Gen (Offline)", format!("n: {} t: {}", config.num_nodes, config.threshold)), &config, |b, _cfg| {
            b.iter(|| {
                //step 1
                let node_config_mpc = node_mpc_configs.get(0).unwrap();
                let cipher_a_share = unsafe{node_config_mpc.beaver_offline_step_one()};

                //step 2
                let (a_cipher, cipher_b_share_i, cipher_c_share_i) = unsafe { node_config_mpc.beaver_offline_step_two(&cipher_a_shares) }.expect("beaver triples generation failed");

                //step 3
                let (cipher_b_res, cipher_c_res) = unsafe { node_0_config.beaver_offline_step_three(&cipher_a, &cipher_b_shares, &cipher_c_shares) }.expect("beaver triples generation failed");

                black_box(cipher_a_share);
                black_box(a_cipher);
                black_box(cipher_b_share_i);
                black_box(cipher_c_share_i);
                black_box(cipher_b_res);
                black_box(cipher_c_res);
            });
        });

        let mut partial_decrypt_shares_x_min_a: BTreeMap<u64, (QFIBox, PartDecZkProof)> = BTreeMap::new();
        let mut partial_decrypt_shares_y_min_b: BTreeMap<u64, (QFIBox, PartDecZkProof)> = BTreeMap::new();

        let node_0_config = node_mpc_configs.get(0).unwrap();
        let cipher_x_min_a = unsafe { node_0_config.subtract_ciphers(&cipher_with_proof_x.ciphertext, &cipher_a) };
        let cipher_y_min_b = unsafe { node_0_config.subtract_ciphers(&cipher_with_proof_y.ciphertext, &cipher_b) };

        for i in 0..config.threshold{
            let node_config_mpc = node_mpc_configs.get(i).unwrap();
            let (partial_decrypt_share, proof) = unsafe{node_config_mpc.partial_decrypt(&cipher_x_min_a)};
            partial_decrypt_shares_x_min_a.insert(i as u64, (partial_decrypt_share,proof));
        }

        for i in 0..config.threshold{
            let node_config_mpc = node_mpc_configs.get(i).unwrap();
            let (partial_decrypt_share, proof) = unsafe{node_config_mpc.partial_decrypt(&cipher_y_min_b)};
            partial_decrypt_shares_y_min_b.insert(i as u64, (partial_decrypt_share,proof));
        }

        group.bench_with_input(BenchmarkId::new("MPC: Threshold decryption", format!("n: {} t: {}", config.num_nodes, config.threshold)), &config, |b, _cfg| {
            b.iter(|| {
                let node_0_config = node_mpc_configs.get(0).unwrap();
                let (_partial_decrypt_share, _proof) = unsafe{node_0_config.partial_decrypt(&cipher_x_min_a)};
                let x_min_a = unsafe { node_0_config.final_decrypt(&cipher_x_min_a, &partial_decrypt_shares_x_min_a) }.unwrap();
                black_box(x_min_a);
            });
        });

        group.bench_with_input(BenchmarkId::new("MPC: Ciphertext Multiplication (Online)", format!("n: {} t: {}", config.num_nodes, config.threshold)), &config, |b, _cfg| {
            b.iter(|| {
                let node_0_config = node_mpc_configs.get(0).unwrap();
                let cipher_x_min_a_res = unsafe { node_0_config.subtract_ciphers(&cipher_with_proof_x.ciphertext, &cipher_a) };
                let cipher_y_min_b_res = unsafe { node_0_config.subtract_ciphers(&cipher_with_proof_y.ciphertext, &cipher_b) };

                let (partial_decrypt_share, proof) = unsafe{node_0_config.partial_decrypt(&cipher_x_min_a)};
                black_box(partial_decrypt_share);
                black_box(proof);
                let (partial_decrypt_share, proof) = unsafe{node_0_config.partial_decrypt(&cipher_y_min_b)};

                let x_min_a = unsafe { node_0_config.final_decrypt(&cipher_x_min_a, &partial_decrypt_shares_x_min_a) }.unwrap();
                let y_min_b = unsafe { node_0_config.final_decrypt(&cipher_y_min_b, &partial_decrypt_shares_y_min_b) }.unwrap();

                let cipherb_xmina = unsafe { node_0_config.scale_cipher(&cipher_b, &x_min_a) };
                let ciphera_yminb = unsafe { node_0_config.scale_cipher(&cipher_a, &y_min_b) };

                let x_min_a_product_y_min_b = unsafe { mpz_mul(&x_min_a, &y_min_b) };

                let mut cipher_result = unsafe { node_0_config.add_ciphers(&ciphera_yminb, &cipherb_xmina) };
                cipher_result = unsafe { node_0_config.add_ciphers(&cipher_result, &cipher_c) };
                cipher_result = unsafe { node_0_config.add_cleartext_to_cipher(&cipher_result, &x_min_a_product_y_min_b) };

                black_box(cipher_x_min_a_res);
                black_box(cipher_y_min_b_res);
                black_box(partial_decrypt_share);
                black_box(proof);
                black_box(cipher_result);
            });
        });

    }
    group.finish();

}

criterion_group!(benches, benchmark_config);
criterion_main!(benches);