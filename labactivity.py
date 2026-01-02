# ============================================================
# AES-128 IMPLEMENTATION WITH MENU AND ROUND DISPLAY
# ============================================================

# ---------------- AES S-BOX -----------------------
# Define the AES S-BOX: a 16x16 lookup table for byte substitution
S_BOX = [
 [99,124,119,123,242,107,111,197,48,1,103,43,254,215,171,118],    # Row 0: 16 byte values
 [202,130,201,125,250,89,71,240,173,212,162,175,156,164,114,192],  # Row 1
 [183,253,147,38,54,63,247,204,52,165,229,241,113,216,49,21],      # Row 2
 [4,199,35,195,24,150,5,154,7,18,128,226,235,39,178,117],          # Row 3
 [9,131,44,26,27,110,90,160,82,59,214,179,41,227,47,132],          # Row 4
 [83,209,0,237,32,252,177,91,106,203,190,57,74,76,88,207],         # Row 5
 [208,239,170,251,67,77,51,133,69,249,2,127,80,60,159,168],        # Row 6
 [81,163,64,143,146,157,56,245,188,182,218,33,16,255,243,210],     # Row 7
 [205,12,19,236,95,151,68,23,196,167,126,61,100,93,25,115],        # Row 8
 [96,129,79,220,34,42,144,136,70,238,184,20,222,94,11,219],        # Row 9
 [224,50,58,10,73,6,36,92,194,211,172,98,145,149,228,121],         # Row 10
 [231,200,55,109,141,213,78,169,108,86,244,234,101,122,174,8],     # Row 11
 [186,120,37,46,28,166,180,198,232,221,116,31,75,189,139,138],     # Row 12
 [112,62,181,102,72,3,246,14,97,53,87,185,134,193,29,158],         # Row 13
 [225,248,152,17,105,217,142,148,155,30,135,233,206,85,40,223],    # Row 14
 [140,161,137,13,191,230,66,104,65,153,45,15,176,84,187,22]        # Row 15
]
"""
Blen Ashagre 051        
Herodawit Addis 056       
"""

# Create an empty 16x16 matrix for the inverse S-BOX (all zeros)
INV_S_BOX = [[0]*16 for _ in range(16)]

# Generate the inverse S-BOX by reversing the S-BOX mapping
for i in range(16):                     # Loop through all 16 rows
    for j in range(16):                 # Loop through all 16 columns in each row
        val = S_BOX[i][j]               # Get the value at position (i,j) in S_BOX
        INV_S_BOX[val >> 4][val & 0x0F] = i*16 + j  # Set inverse mapping: position determined by value bits

# Define round constants for key expansion (10 rounds, each with 4-byte word)
RCON = [
 [1,0,0,0],      # Round 1 constant: 0x01 in first byte
 [2,0,0,0],      # Round 2 constant: 0x02 in first byte  
 [4,0,0,0],      # Round 3 constant: 0x04 in first byte
 [8,0,0,0],      # Round 4 constant: 0x08 in first byte
 [16,0,0,0],     # Round 5 constant: 0x10 in first byte
 [32,0,0,0],     # Round 6 constant: 0x20 in first byte
 [64,0,0,0],     # Round 7 constant: 0x40 in first byte
 [128,0,0,0],    # Round 8 constant: 0x80 in first byte
 [27,0,0,0],     # Round 9 constant: 0x1B in first byte (modulo reduction)
 [54,0,0,0]      # Round 10 constant: 0x36 in first byte
]

# ---------------- BASIC OPERATIONS --------------------------
def xor_words(a, b):                                 # Function to XOR two lists of bytes
    return [x ^ y for x, y in zip(a, b)]            # XOR each corresponding pair of bytes

def rot_word(word):                                  # Function to rotate a word left by 1 byte
    return word[1:] + word[:1]                       # Slice from index 1 to end + first element

def sub_word(word):                                  # Function to substitute bytes using S-BOX
    return [S_BOX[b >> 4][b & 0x0F] for b in word]  # For each byte, lookup in S_BOX using nibbles

# ---------------- KEY EXPANSION -----------------------------
def key_expansion(key):                                     # Expand 16-byte key to 44 words
    key_bytes = [ord(c) for c in key[:16]]                  # Convert string to list of ASCII values
    w = [key_bytes[i:i+4] for i in range(0, 16, 4)]         # Split into 4 initial words (4 bytes each)

    for i in range(4, 44):                                  # Generate remaining 40 words (4 to 43)
        temp = w[i-1]                                       # Start with previous word
        if i % 4 == 0:                                      # Every 4th word needs special treatment
            temp = xor_words(sub_word(rot_word(temp)), RCON[i//4 - 1])  # Rotate, substitute, XOR with RCON
        w.append(xor_words(w[i-4], temp))                   # XOR with word 4 positions back and append
    return w                                                # Return all 44 words

def words_to_state(words):                                  # Convert 4 words to 4x4 state matrix
    return [[words[c][r] for c in range(4)] for r in range(4)]  # Create matrix: rows from word bytes

def print_state(state, name="State"):                       # Display state matrix in hex format
    print(f"{name}:")                                       # Print state name
    for row in state:                                       # For each row in state
        print(' '.join(f"{b:02X}" for b in row))           # Print bytes as 2-digit hex, space-separated
    print()                                                 # Print empty line after state

# ---------------- STATE OPERATIONS --------------------------
def add_round_key(state, round_words):                      # XOR state with round key
    rk = words_to_state(round_words)                       # Convert round words to state format
    for i in range(4):                                      # Loop through 4 rows
        for j in range(4):                                  # Loop through 4 columns
            state[i][j] ^= rk[i][j]                        # XOR state byte with round key byte
    print_state(state, "After AddRoundKey")                 # Display state after operation
    print_state(rk, "Round Key")                           # Display the round key used

def sub_bytes(state):                                       # Substitute all bytes using S-BOX
    for i in range(4):                                      # Loop through 4 rows
        for j in range(4):                                  # Loop through 4 columns
            b = state[i][j]                                 # Get current byte
            state[i][j] = S_BOX[b >> 4][b & 0x0F]          # Replace with S-BOX value
    print_state(state, "After SubBytes")                    # Display state after operation

def inv_sub_bytes(state):                                   # Inverse byte substitution for decryption
    for i in range(4):                                      # Loop through 4 rows
        for j in range(4):                                  # Loop through 4 columns
            b = state[i][j]                                 # Get current byte
            state[i][j] = INV_S_BOX[b >> 4][b & 0x0F]      # Replace with inverse S-BOX value
    print_state(state, "After InvSubBytes")                 # Display state after operation

def shift_rows(state):                                      # Shift rows left by different amounts
    state[1] = state[1][1:] + state[1][:1]                  # Row 1: rotate left by 1
    state[2] = state[2][2:] + state[2][:2]                  # Row 2: rotate left by 2
    state[3] = state[3][3:] + state[3][:3]                  # Row 3: rotate left by 3
    print_state(state, "After ShiftRows")                   # Display state after operation

def inv_shift_rows(state):                                  # Inverse shift rows for decryption
    state[1] = state[1][-1:] + state[1][:-1]                # Row 1: rotate right by 1
    state[2] = state[2][-2:] + state[2][:-2]                # Row 2: rotate right by 2
    state[3] = state[3][-3:] + state[3][:-3]                # Row 3: rotate right by 3
    print_state(state, "After InvShiftRows")                # Display state after operation

# ---------------- MIX COLUMNS -------------------------------
def gmul(a, b):                                             # Galois Field multiplication in GF(2^8)
    p = 0                                                   # Initialize product to 0
    for _ in range(8):                                      # Process all 8 bits of b
        if b & 1:                                           # If least significant bit of b is 1
            p ^= a                                          # XOR a to product
        hi = a & 0x80                                       # Check if a has high bit set (0x80 = 128)
        a = (a << 1) & 0xFF                                 # Shift a left, keep in 0-255 range
        if hi:                                              # If high bit was set before shifting
            a ^= 0x1B                                       # XOR with reduction polynomial
        b >>= 1                                             # Shift b right to process next bit
    return p                                                # Return final product

def mix_columns(state):                                     # Mix columns transformation
    for c in range(4):                                      # Process each of the 4 columns
        col = [state[r][c] for r in range(4)]               # Extract column as list of 4 bytes
        # Row 0: 2*col[0] ⊕ 3*col[1] ⊕ col[2] ⊕ col[3]
        state[0][c] = gmul(col[0],2)^gmul(col[1],3)^col[2]^col[3]
        # Row 1: col[0] ⊕ 2*col[1] ⊕ 3*col[2] ⊕ col[3]
        state[1][c] = col[0]^gmul(col[1],2)^gmul(col[2],3)^col[3]
        # Row 2: col[0] ⊕ col[1] ⊕ 2*col[2] ⊕ 3*col[3]
        state[2][c] = col[0]^col[1]^gmul(col[2],2)^gmul(col[3],3)
        # Row 3: 3*col[0] ⊕ col[1] ⊕ col[2] ⊕ 2*col[3]
        state[3][c] = gmul(col[0],3)^col[1]^col[2]^gmul(col[3],2)
    print_state(state, "After MixColumns")                  # Display state after operation

def inv_mix_columns(state):                                 # Inverse mix columns for decryption
    for c in range(4):                                      # Process each of the 4 columns
        col = [state[r][c] for r in range(4)]               # Extract column as list of 4 bytes
        # Row 0: 14*col[0] ⊕ 11*col[1] ⊕ 13*col[2] ⊕ 9*col[3]
        state[0][c] = gmul(col[0],14)^gmul(col[1],11)^gmul(col[2],13)^gmul(col[3],9)
        # Row 1: 9*col[0] ⊕ 14*col[1] ⊕ 11*col[2] ⊕ 13*col[3]
        state[1][c] = gmul(col[0],9)^gmul(col[1],14)^gmul(col[2],11)^gmul(col[3],13)
        # Row 2: 13*col[0] ⊕ 9*col[1] ⊕ 14*col[2] ⊕ 11*col[3]
        state[2][c] = gmul(col[0],13)^gmul(col[1],9)^gmul(col[2],14)^gmul(col[3],11)
        # Row 3: 11*col[0] ⊕ 13*col[1] ⊕ 9*col[2] ⊕ 14*col[3]
        state[3][c] = gmul(col[0],11)^gmul(col[1],13)^gmul(col[2],9)^gmul(col[3],14)
    print_state(state, "After InvMixColumns")               # Display state after operation

# ---------------- AES ENCRYPTION ----------------------------
def aes_encrypt(plaintext, key):                            # Main encryption function
    # Convert 16-character plaintext to 4x4 state matrix (column-major order)
    state = [[ord(plaintext[i + 4*j]) for i in range(4)] for j in range(4)]
    keys = key_expansion(key)                               # Generate all round keys

    print_state(state, "Initial State")                     # Display initial plaintext state
    add_round_key(state, keys[0:4])                         # Initial AddRoundKey with first 4 words

    for r in range(1, 10):                                  # 9 main rounds (1 through 9)
        print(f"--- Round {r} ---")                         # Print round header
        sub_bytes(state)                                    # 1. SubBytes
        shift_rows(state)                                   # 2. ShiftRows
        mix_columns(state)                                  # 3. MixColumns
        add_round_key(state, keys[4*r:4*(r+1)])             # 4. AddRoundKey

    print("--- Final Round ---")                            # Print final round header
    sub_bytes(state)                                        # Final SubBytes (no MixColumns)
    shift_rows(state)                                       # Final ShiftRows
    add_round_key(state, keys[40:44])                       # Final AddRoundKey with last 4 words
    return state                                            # Return ciphertext as state matrix

# ---------------- AES DECRYPTION ----------------------------
def aes_decrypt(state, key):                                # Main decryption function
    keys = key_expansion(key)                               # Generate all round keys

    print_state(state, "Initial Cipher State")              # Display initial ciphertext state
    add_round_key(state, keys[40:44])                       # Start with last round key

    for r in range(9, 0, -1):                               # 9 inverse rounds (9 down to 1)
        print(f"--- Round {r} ---")                         # Print round header
        inv_shift_rows(state)                               # 1. InvShiftRows
        inv_sub_bytes(state)                                # 2. InvSubBytes
        add_round_key(state, keys[4*r:4*(r+1)])             # 3. AddRoundKey
        inv_mix_columns(state)                              # 4. InvMixColumns

    print("--- Final Round ---")                            # Print final round header
    inv_shift_rows(state)                                   # Final InvShiftRows
    inv_sub_bytes(state)                                    # Final InvSubBytes
    add_round_key(state, keys[0:4])                         # Final AddRoundKey with first 4 words
    return state                                            # Return plaintext as state matrix

# ---------------- MAIN MENU ------------------------------
def main():                                                 # Main program interface
    print("AES-128 Encryption/Decryption")                  # Print program title
    print("1. Encrypt")                                     # Option 1: Encryption
    print("2. Decrypt")                                     # Option 2: Decryption
    choice = input("Enter choice: ")                        # Get user choice

    text = input("Enter 16-character text: ")               # Get input text (16 chars exactly)
    key = input("Enter 16-character key: ")                 # Get encryption key (16 chars exactly)

    if len(text) != 16 or len(key) != 16:                   # Validate input lengths
        print("Text and key must be exactly 16 characters.")# Error message for wrong length
        return                                              # Exit if invalid

    if choice == '1':                                       # If user chose encryption
        cipher = aes_encrypt(text, key)                     # Call encryption function
        print("Ciphertext State:")                          # Print result header
        print_state(cipher)                                 # Display final ciphertext state
    elif choice == '2':                                     # If user chose decryption
        # Convert input text to ciphertext state matrix
        cipher_input = [ord(c) for c in text]               # Convert string to ASCII values
        cipher_state = [[cipher_input[i + 4*j] for i in range(4)] for j in range(4)]  # Create state matrix
        plain = aes_decrypt(cipher_state, key)              # Call decryption function
        # Convert state matrix back to string (column-major order)
        recovered = ''.join(chr(plain[j][i]) for i in range(4) for j in range(4))
        print("Recovered Plaintext:", recovered)            # Display recovered plaintext
    else:                                                   # If invalid choice entered
        print("Invalid choice.")                            # Print error message

if __name__ == "__main__":                                  # If script is run directly
    main()                                                  # Execute main program