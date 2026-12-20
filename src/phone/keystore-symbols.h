// Candidate image order based on @OiviaDesu's contribution in PR #4.
// Addresses come from exports or the active cache on the device.
typedef struct {
    const char *name;
    unsigned image;
} MappedSymbol;

static const char *const keystore_images[] = {
    "/System/Library/PrivateFrameworks/MobileKeyBag.framework/MobileKeyBag",
    "/System/Library/Frameworks/CryptoTokenKit.framework/CryptoTokenKit",
};

static const MappedSymbol keystore_symbols[] = {
    {"aks_create_bag", 0},
    {"aks_unload_bag", 0},
    {"aks_create_signing_key", 0},
    {"aks_create_signing_key_with_params", 0},
    {"aks_sign_signing_key", 0},
    {"aks_remote_session", 0},
    {"aks_remote_session_step", 0},
    {"aks_remote_session_reset", 0},
    {"aks_remote_session_token", 0},
    {"aks_remote_peer_confirm", 0},
    {"aks_remote_peer_setup", 0},
    {"aks_validate_local_key", 0},
    {"aks_remote_peer_get_state", 0},
    {"aks_remote_peer_drop", 0},
    {"aks_params_create", 1},
    {"aks_params_set_data", 1},
    {"aks_params_set_number", 1},
    {"aks_params_get_der", 1},
};
