use criterion::{black_box, Criterion, criterion_group, criterion_main};
use rand::{Rng, thread_rng};
use tfhe::prelude::*;
use tfhe::{generate_keys, set_server_key, ConfigBuilder, FheUint32, FheUint256, FheUint64, FheUint128};
use tfhe::integer::bigint::static_unsigned::StaticUnsignedBigInt;
use tfhe::integer::U256;

fn get_ran_u256() -> StaticUnsignedBigInt<4> {
    let mut rng = thread_rng();
    let rand_number_1: u128 = rng.gen();
    let rand_number_2: u128 = rng.gen();
    let clear_a = U256::from((rand_number_1,rand_number_2));
    return clear_a;
}
fn get_ran_u128() -> u128 {
    let mut rng = thread_rng();
    let rand_number_1: u128 = rng.gen();
    return rand_number_1;
}

fn get_ran_u64() -> u64 {
    let mut rng = thread_rng();
    let rand_number_1: u64 = rng.gen();
    return rand_number_1;
}

fn get_ran_u32() -> u32 {
    let mut rng = thread_rng();
    let rand_number_1: u32 = rng.gen();
    return rand_number_1;
}

fn benchmark_config(c: &mut Criterion) {

    let config = ConfigBuilder::default().build();
    let (client_key, server_key) = generate_keys(config);
    set_server_key(server_key);

    // Encryption Benchmarks
    let clear_a = get_ran_u32();
    c.bench_function("ZamaFHE: Encryption 32 bit", |b|
        b.iter(|| {
            let res = FheUint32::try_encrypt(clear_a, &client_key).unwrap();
            black_box(res);
        })
    );

    let clear_a = get_ran_u64();
    c.bench_function("ZamaFHE: Encryption 64 bit", |b|
        b.iter(|| {
            let res = FheUint64::try_encrypt(clear_a, &client_key).unwrap();
            black_box(res);
        })
    );
    let clear_a = get_ran_u128();
    c.bench_function("ZamaFHE: Encryption 128 bit", |b|
        b.iter(|| {
            let res = FheUint128::try_encrypt(clear_a, &client_key).unwrap();
            black_box(res);
        })
    );
    let clear_a = get_ran_u256();
    c.bench_function("ZamaFHE: Encryption 256 bit", |b|
        b.iter(|| {
            let res = FheUint256::try_encrypt(clear_a, &client_key).unwrap();
            black_box(res);
        })
    );

    // Decryption Benchmarks
    let clear_a = get_ran_u32();
    let encrypted_a = FheUint32::try_encrypt(clear_a, &client_key).unwrap();
    c.bench_function("ZamaFHE: Decryption 32 bit", |b| {
        b.iter(|| {
            let clear_res: u32 = encrypted_a.decrypt(&client_key);
            black_box(clear_res)
        })
    });

    let clear_a = get_ran_u64();
    let encrypted_a = FheUint64::try_encrypt(clear_a, &client_key).unwrap();
    c.bench_function("ZamaFHE: Decryption 64 bit", |b| {
        b.iter(|| {
            let clear_res: u64 = encrypted_a.decrypt(&client_key);
            black_box(clear_res)
        })
    });

    let clear_a = get_ran_u128();
    let encrypted_a = FheUint128::try_encrypt(clear_a, &client_key).unwrap();
    c.bench_function("ZamaFHE: Decryption 128 bit", |b| {
        b.iter(|| {
            let clear_res: u128 = encrypted_a.decrypt(&client_key);
            black_box(clear_res)
        })
    });

    let clear_a = get_ran_u256();
    let encrypted_a = FheUint256::try_encrypt(clear_a, &client_key).unwrap();
    c.bench_function("ZamaFHE: Decryption 256 bit", |b| {
        b.iter(|| {
            let clear_res: U256 = encrypted_a.decrypt(&client_key);
            black_box(clear_res)
        })
    });

    // Ciphertext Addition

    let clear_a = get_ran_u32();
    let encrypted_a = FheUint32::try_encrypt(clear_a, &client_key).unwrap();
    let clear_b = get_ran_u32();
    let encrypted_b = FheUint32::try_encrypt(clear_b, &client_key).unwrap();
    c.bench_function("ZamaFHE: Ciphertext Addition 32 bit", |b| {
        b.iter(|| {
            let res = encrypted_a.clone()+encrypted_b.clone();
            black_box(res);
        })
    });

    let clear_a = get_ran_u64();
    let encrypted_a = FheUint64::try_encrypt(clear_a, &client_key).unwrap();
    let clear_b = get_ran_u64();
    let encrypted_b = FheUint64::try_encrypt(clear_b, &client_key).unwrap();
    c.bench_function("ZamaFHE: Ciphertext Addition 64 bit", |b| {
        b.iter(|| {
            let res = encrypted_a.clone()+encrypted_b.clone();
            black_box(res);
        })
    });

    let clear_a = get_ran_u128();
    let encrypted_a = FheUint128::try_encrypt(clear_a, &client_key).unwrap();
    let clear_b = get_ran_u128();
    let encrypted_b = FheUint128::try_encrypt(clear_b, &client_key).unwrap();
    c.bench_function("ZamaFHE: Ciphertext Addition 128 bit", |b| {
        b.iter(|| {
            let res = encrypted_a.clone()+encrypted_b.clone();
            black_box(res);
        })
    });

    let clear_a = get_ran_u256();
    let encrypted_a = FheUint256::try_encrypt(clear_a, &client_key).unwrap();
    let clear_b = get_ran_u256();
    let encrypted_b = FheUint256::try_encrypt(clear_b, &client_key).unwrap();
    c.bench_function("ZamaFHE: Ciphertext Addition 256 bit", |b| {
        b.iter(|| {
            let res = encrypted_a.clone()+encrypted_b.clone();
            black_box(res);
        })
    });


    // Ciphertext Addition with Plaintext

    let clear_a = get_ran_u32();
    let encrypted_a = FheUint32::try_encrypt(clear_a, &client_key).unwrap();
    let clear_b = get_ran_u32();
    c.bench_function("ZamaFHE: Ciphertext Addition with Pt 32 bit", |b| {
        b.iter(|| {
            let res = encrypted_a.clone()+clear_b;
            black_box(res);
        })
    });

    let clear_a = get_ran_u64();
    let encrypted_a = FheUint64::try_encrypt(clear_a, &client_key).unwrap();
    let clear_b = get_ran_u64();
    c.bench_function("ZamaFHE: Ciphertext Addition with Pt 64 bit", |b| {
        b.iter(|| {
            let res = encrypted_a.clone()+clear_b;
            black_box(res);
        })
    });

    let clear_a = get_ran_u128();
    let encrypted_a = FheUint128::try_encrypt(clear_a, &client_key).unwrap();
    let clear_b = get_ran_u128();
    c.bench_function("ZamaFHE: Ciphertext Addition with Pt 128 bit", |b| {
        b.iter(|| {
            let res = encrypted_a.clone()+clear_b;
            black_box(res);
        })
    });

    let clear_a = get_ran_u256();
    let encrypted_a = FheUint256::try_encrypt(clear_a, &client_key).unwrap();
    let clear_b = get_ran_u256();
    c.bench_function("ZamaFHE: Ciphertext Addition with Pt 256 bit", |b| {
        b.iter(|| {
            let res = encrypted_a.clone()+clear_b;
            black_box(res);
        })
    });

    // Ciphertext Multiplication with Plaintext

    let clear_a = get_ran_u32();
    let encrypted_a = FheUint32::try_encrypt(clear_a, &client_key).unwrap();
    let clear_b = get_ran_u32();
    c.bench_function("ZamaFHE: Ciphertext Multiplication with Pt 32 bit", |b| {
        b.iter(|| {
            let res = encrypted_a.clone()*clear_b;
            black_box(res);
        })
    });

    let clear_a = get_ran_u64();
    let encrypted_a = FheUint64::try_encrypt(clear_a, &client_key).unwrap();
    let clear_b = get_ran_u64();
    c.bench_function("ZamaFHE: Ciphertext Multiplication with Pt 64 bit", |b| {
        b.iter(|| {
            let res = encrypted_a.clone()*clear_b;
            black_box(res);
        })
    });

    let clear_a = get_ran_u128();
    let encrypted_a = FheUint128::try_encrypt(clear_a, &client_key).unwrap();
    let clear_b = get_ran_u128();
    c.bench_function("ZamaFHE: Ciphertext Multiplication with Pt 128 bit", |b| {
        b.iter(|| {
            let res = encrypted_a.clone()*clear_b;
            black_box(res);
        })
    });

    let clear_a = get_ran_u256();
    let encrypted_a = FheUint256::try_encrypt(clear_a, &client_key).unwrap();
    let clear_b = get_ran_u256();
    c.bench_function("ZamaFHE: Ciphertext Multiplication with Pt 256 bit", |b| {
        b.iter(|| {
            let res = encrypted_a.clone()*clear_b;
            black_box(res);
        })
    });

    // Ciphertext Multiplication

    let clear_a = get_ran_u32();
    let encrypted_a = FheUint32::try_encrypt(clear_a, &client_key).unwrap();
    let clear_b = get_ran_u32();
    let encrypted_b = FheUint32::try_encrypt(clear_b, &client_key).unwrap();
    c.bench_function("ZamaFHE: Ciphertext Multiplication 32 bit", |b| {
        b.iter(|| {
            let res = encrypted_a.clone()*encrypted_b.clone();
            black_box(res);
        })
    });

    let clear_a = get_ran_u64();
    let encrypted_a = FheUint64::try_encrypt(clear_a, &client_key).unwrap();
    let clear_b = get_ran_u64();
    let encrypted_b = FheUint64::try_encrypt(clear_b, &client_key).unwrap();
    c.bench_function("ZamaFHE: Ciphertext Multiplication 64 bit", |b| {
        b.iter(|| {
            let res = encrypted_a.clone()*encrypted_b.clone();
            black_box(res);
        })
    });

    let clear_a = get_ran_u128();
    let encrypted_a = FheUint128::try_encrypt(clear_a, &client_key).unwrap();
    let clear_b = get_ran_u128();
    let encrypted_b = FheUint128::try_encrypt(clear_b, &client_key).unwrap();
    c.bench_function("ZamaFHE: Ciphertext Multiplication 128 bit", |b| {
        b.iter(|| {
            let res = encrypted_a.clone()*encrypted_b.clone();
            black_box(res);
        })
    });

    let clear_a = get_ran_u256();
    let encrypted_a = FheUint256::try_encrypt(clear_a, &client_key).unwrap();
    let clear_b = get_ran_u256();
    let encrypted_b = FheUint256::try_encrypt(clear_b, &client_key).unwrap();
    c.bench_function("ZamaFHE: Ciphertext Multiplication 256 bit", |b| {
        b.iter(|| {
            let res = encrypted_a.clone()*encrypted_b.clone();
            black_box(res);
        })
    });


}

criterion_group!(benches, benchmark_config);
criterion_main!(benches);