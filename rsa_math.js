// --- SECTION 1: PRIMITIVES & HELPERS (Replacing imports) ---

// 1. Greatest Common Divisor
const gcd = (a: bigint, b: bigint): bigint => {
  return b === 0n ? a : gcd(b, a % b);
};

// 2. Extended Euclidean Algorithm to find Modular Inverse
const modinv = (a: bigint, m: bigint): bigint => {
  let [old_r, r] = [a, m];
  let [old_t, t] = [1n, 0n];

  while (r > 0n) {
    const q = old_r / r;
    [old_r, r] = [r, old_r - q * r];
    [old_t, t] = [t, old_t - q * t];
  }

  // If gcd != 1, inverse doesn't exist
  if (old_r > 1n) throw new Error("Modular inverse does not exist");
  
  // Ensure positive result
  return old_t < 0n ? old_t + m : old_t;
};

// 3. Binary Exponentiation (Modular Power)
const binexpmod = (base: bigint, exp: bigint, mod: bigint): bigint => {
  let result = 1n;
  base = base % mod;
  while (exp > 0n) {
    if (exp % 2n === 1n) result = (result * base) % mod;
    exp = exp / 2n;
    base = (base * base) % mod;
  }
  return result;
};

// 4. Simple Text Encoding (String -> BigInt)
const encode = (str: string): bigint => {
  return BigInt('0x' + Buffer.from(str, 'utf8').toString('hex'));
};

// 5. Simple Text Decoding (BigInt -> String)
const decode = (int: bigint): string => {
  const hex = int.toString(16);
  return Buffer.from(hex.length % 2 ? '0' + hex : hex, 'hex').toString('utf8');
};

// --- SECTION 2: CORE RSA FUNCTIONS ---

interface PublicKey {
  e: bigint;
  N: bigint;
}

interface PrivateKey {
  d: bigint;
  N: bigint;
}

interface KeyPair {
  publicKey: PublicKey;
  privateKey: PrivateKey;
}

export const key_creation = (p: bigint, q: bigint, e: bigint): KeyPair => {
  const N = p * q;
  const phi = (p - 1n) * (q - 1n);

  // Ensure e and phi are coprime
  if (gcd(e, phi) === 1n) {
    const d = modinv(e, phi);
    return { 
      publicKey: { e, N }, 
      privateKey: { d, N } 
    };
  } else {
    throw new Error("The value 'e' is not coprime with phi(N). Choose a different 'e'.");
  }
};

export const encrypt_rsa = (m: bigint, key: PublicKey): bigint => {
  return binexpmod(m, key.e, key.N);
};

export const decrypt_rsa = (c: bigint, key: PrivateKey): bigint => {
  return binexpmod(c, key.d, key.N);
};

// --- SECTION 3: DIGITAL SIGNATURES (Added based on context) ---

/* Sign: s = m^d mod N 
   (Uses Private Key)
*/
export const sign_rsa = (m: bigint, key: PrivateKey): bigint => {
  return binexpmod(m, key.d, key.N);
};

/* Verify: m = s^e mod N 
   (Uses Public Key - checks if result matches original message hash)
*/
export const verify_rsa = (s: bigint, key: PublicKey): bigint => {
  return binexpmod(s, key.e, key.N);
};


// --- SECTION 4: EXECUTION ---

// User defined constants
const p = 1000000000000066600000000000001n;
const q = 65537n; // Using 65537 as the second prime 'q'
const e_input = 948047n; // User defined 'e'

console.log("--- Generating Keys ---");
const { publicKey, privateKey } = key_creation(p, q, e_input);
console.log(`Modulus N: ${publicKey.N}`);
console.log(`Public e:  ${publicKey.e}`);
console.log(`Private d: ${privateKey.d}`);

console.log("\n--- Encryption Demo ---");
const msgStr = "Web3Bridge";
const msgInt = encode(msgStr);
console.log(`Original: ${msgStr} (${msgInt})`);

const encrypted = encrypt_rsa(msgInt, publicKey);
console.log(`Encrypted: ${encrypted}`);

const decrypted = decrypt_rsa(encrypted, privateKey);
console.log(`Decrypted: ${decode(decrypted)}`);

console.log("\n--- Digital Signature Demo ---");
// 1. Sign the message hash (simulated by msgInt)
const signature = sign_rsa(msgInt, privateKey);
console.log(`Signature: ${signature}`);

// 2. Verify the signature
const verifiedMsg = verify_rsa(signature, publicKey);
console.log(`Verified:  ${verifiedMsg}`);
console.log(`Is Valid?  ${verifiedMsg === msgInt}`);
