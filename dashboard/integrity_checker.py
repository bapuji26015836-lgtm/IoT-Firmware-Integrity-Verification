def compare_hashes(received_hash, trusted_hash):
    """Compare the received firmware hash with the trusted hash."""

    received_hash = received_hash.strip().upper()
    trusted_hash = trusted_hash.strip().upper()

    if len(received_hash) != 64 or len(trusted_hash) != 64:
        return "INVALID"

    if received_hash == trusted_hash:
        return "VERIFIED"

    return "TAMPERED"