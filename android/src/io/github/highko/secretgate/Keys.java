package io.github.highko.secretgate;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;

import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;

// Only the public key leaves AndroidKeyStore. A biometric unlocks one operation.
final class Keys {
    private static final String STORE = "AndroidKeyStore";
    private static final String ALIAS = "phone-gate-v1";

    private static KeyStore store() throws Exception {
        KeyStore ks = KeyStore.getInstance(STORE);
        ks.load(null);
        return ks;
    }

    static void forget() throws Exception {
        store().deleteEntry(ALIAS);
    }

    static byte[] enroll() throws Exception {
        forget();
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", STORE);
        generator.initialize(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                .setInvalidatedByBiometricEnrollment(true)
                .build());
        generator.generateKeyPair();
        checkedKey();
        return store().getCertificate(ALIAS).getPublicKey().getEncoded();
    }

    private static PrivateKey checkedKey() throws Exception {
        PrivateKey key = (PrivateKey) store().getKey(ALIAS, null);
        KeyInfo info = KeyFactory.getInstance("EC", STORE).getKeySpec(key, KeyInfo.class);
        int level = info.getSecurityLevel();
        if ((level != KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT
                && level != KeyProperties.SECURITY_LEVEL_STRONGBOX)
                || !info.isUserAuthenticationRequired()
                || !info.isUserAuthenticationRequirementEnforcedBySecureHardware()
                || info.getUserAuthenticationType() != KeyProperties.AUTH_BIOMETRIC_STRONG
                || info.getUserAuthenticationValidityDurationSeconds() > 0) {
            throw new SecurityException("Hardware biometric protection unavailable.");
        }
        return key;
    }

    static Signature begin() throws Exception {
        Signature op = Signature.getInstance("SHA256withECDSA");
        op.initSign(checkedKey());
        return op;
    }
}
