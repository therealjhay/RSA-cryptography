// Extended Euclidean Algorithm 
function extendedGCD(a, b) {
    let old_r = a, r = b;
    let old_s = 1n, s = 0n;
    let old_t = 0n, t = 1n;

    while (r !== 0n) {
        const quotient = old_r / r;
        
        [old_r, r] = [r, old_r - quotient * r];
        
        [old_s, s] = [s, old_s - quotient * s];
        [old_t, t] = [t, old_t - quotient * t];
    }

    return { gcd: old_r, x: old_s, y: old_t };
}

function modInverse(e, phi) {
    const result = extendedGCD(e, phi);
    
    if (result.gcd !== 1n) {
        throw new Error('Modular inverse does not exist (e and phi are not coprime)');
    }
    
    return (result.x % phi + phi) % phi;
}

function modPow(base, exp, mod) {
    let result = 1n;
    base = base % mod;
    while (exp > 0n) {
        if (exp % 2n === 1n) result = (result * base) % mod;
        exp = exp / 2n;
        base = (base * base) % mod;
    }
    return result;
}

const p = 61n;
const q = 53n;

const n = p * q;            // 3233
const phi = (p - 1n) * (q - 1n); // 3120

const e = 17n; // Commonly 65537, but 17 works for small numbers

const d = modInverse(e, phi);

console.log(`Public Key: (e=${e}, n=${n})`);
console.log(`Private Key: (d=${d}, n=${n})`);

const messageHash = 65n; 

const signature = modPow(messageHash, d, n);
console.log(`\nSignature for hash '${messageHash}': ${signature}`);

const verifiedHash = modPow(signature, e, n);
console.log(`Verified Hash: ${verifiedHash}`);

if (verifiedHash === messageHash) {
    console.log("SUCCESS: Signature matches.");
} else {
    console.log("FAILURE: Signature invalid.");
}