const KECCAK_LANES: usize = 25; // 5x5 lanes

// For SHA3-256:
// Rate (r) = 1600 - 2*256 = 1088 bits = 136 bytes
// Capacity (c) = 512 bits
const RATE_BYTES: usize = 136;
const OUTPUT_BYTES: usize = 32; // 256 / 8 = 32

pub struct Sha3_256 {
    state: [u64; KECCAK_LANES],
    buffer: Vec<u8>,
}

impl Sha3_256 {
    pub fn new() -> Self {
        Sha3_256 {
            state: [0u64; KECCAK_LANES],
            buffer: Vec::with_capacity(RATE_BYTES),
        }
    }

    /// Feeds input data into the hasher.
    pub fn update(&mut self, data: &[u8]) {
        self.buffer.extend_from_slice(data);
        while self.buffer.len() >= RATE_BYTES {
            let chunk = self.buffer.drain(..RATE_BYTES).collect::<Vec<u8>>();
            self.absorb_block(&chunk);
        }
    }

    /// Finalises the hash calculation and returns the 32-byte result.
    pub fn finalize(mut self) -> [u8; OUTPUT_BYTES] {
        // Padding: append '01' bits, then 10*1 padding
        // This results in a first padding byte of 0x06
        self.buffer.push(0x06);
        while self.buffer.len() % RATE_BYTES != RATE_BYTES - 1 {
            self.buffer.push(0x00);
        }
        // Final bit of padding is 1, making the last byte 0x80
        self.buffer.push(0x80);

        let block = std::mem::take(&mut self.buffer);

        // Absorb the final (single) block.
        self.absorb_block(&block);

        // Squeezing the output
        let mut hash = [0u8; OUTPUT_BYTES];
        let state_bytes = self.get_state_bytes();
        hash.copy_from_slice(&state_bytes[..OUTPUT_BYTES]);
        
        hash
    }

    /// Absorbs a single block of `RATE_BYTES` into the state.
    fn absorb_block(&mut self, block: &[u8]) {
        assert_eq!(block.len(), RATE_BYTES);
        for i in 0..(RATE_BYTES / 8) {
            let word = u64::from_le_bytes(block[i*8..(i+1)*8].try_into().unwrap());
            self.state[i] ^= word;
        }
        keccak_f1600(&mut self.state);
    }
    
    /// Helper to get the state as a little-endian byte array.
    fn get_state_bytes(&self) -> Vec<u8> {
        self.state.iter().flat_map(|&lane| lane.to_le_bytes()).collect()
    }
}

/// The Keccak-f[1600] permutation function (24 rounds).
fn keccak_f1600(state: &mut [u64; KECCAK_LANES]) {
    for i in 0..24 {
        theta(state);
        rho(state);
        pi(state);
        chi(state);
        iota(state, i);
    }
}

/// The θ (theta) step function.
fn theta(a: &mut [u64; KECCAK_LANES]) {
    let mut c = [0u64; 5];
    for x in 0..5 {
        c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
    }

    for x in 0..5 {
        let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        for y in 0..5 {
            a[x + 5 * y] ^= d;
        }
    }
}

/// The ρ (rho) step function. Rotates lanes by a fixed offset.
fn rho(a: &mut [u64; KECCAK_LANES]) {
    const ROTATION_OFFSETS: [[u32; 5]; 5] = [
        [0, 36, 3, 41, 18],
        [1, 44, 10, 45, 2],
        [62, 6, 43, 15, 61],
        [28, 55, 25, 21, 56],
        [27, 20, 39, 8, 14],
    ];
    // Note: The lane at (0,0) is not rotated (offset 0).
    for y in 0..5 {
        for x in 0..5 {
            a[x + 5*y] = a[x + 5*y].rotate_left(ROTATION_OFFSETS[y][x]);
        }
    }
}

/// The π (pi) step function. Permutes the positions of the lanes.
fn pi(a: &mut [u64; KECCAK_LANES]) {
    let mut temp = [0u64; KECCAK_LANES];
    for y in 0..5 {
        for x in 0..5 {
            // New coordinates are (y, (2x + 3y) mod 5)
            temp[y + 5 * ((2*x + 3*y) % 5)] = a[x + 5 * y];
        }
    }
    a.copy_from_slice(&temp);
}


/// The χ (chi) step function. A non-linear mixing operation.
fn chi(a: &mut [u64; KECCAK_LANES]) {
    let mut temp_row = [0u64; 5];
    for y in 0..5 {
        for x in 0..5 {
            temp_row[x] = a[x + 5*y];
        }
        for x in 0..5 {
            a[x + 5*y] = temp_row[x] ^ (!temp_row[(x+1)%5] & temp_row[(x+2)%5]);
        }
    }
}

/// The ι (iota) step function. XORs a round constant to break symmetry.
fn iota(a: &mut [u64; KECCAK_LANES], round_index: usize) {
    const ROUND_CONSTANTS: [u64; 24] = [
        0x0000000000000001, 0x0000000000008082, 0x800000000000808a,
        0x8000000080008000, 0x000000000000808b, 0x0000000080000001,
        0x8000000080008081, 0x8000000000008009, 0x000000000000008a,
        0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
        0x000000008000808b, 0x800000000000008b, 0x8000000000008089,
        0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
        0x000000000000800a, 0x800000008000000a, 0x8000000080008081,
        0x8000000000008080, 0x0000000080000001, 0x8000000080008008
    ];
    a[0] ^= ROUND_CONSTANTS[round_index];
}

fn main() {
    let input_str = "Hello, world!";

    let mut hasher = Sha3_256::new();
    hasher.update(input_str.as_bytes());
    let hash_result = hasher.finalize();

    let hex_string: String = hash_result.iter().map(|b| format!("{:02x}", b)).collect();

    println!("Input data: \"{}\"", input_str);
    println!("SHA3-256 Hash: {}", hex_string);
    
    let expected = "54283fa8c5da7a69eef934023e41ec4dfbf873313ba7291bf246ce24a6dc93c2";
    println!("Expected Hash: {}", expected);

    assert_eq!(hex_string, expected);
    println!("\n✅ Hash matches the expected value!");
}