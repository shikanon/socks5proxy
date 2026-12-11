package com.shikanon.socks5proxy;

import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import java.nio.charset.StandardCharsets;
import java.security.KeyStore;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

final class ProfilePassword {
    private static final String ALIAS = "socks5proxy.profile";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final String PASSWORD = "proxy_password";
    private static final String NONCE = "proxy_nonce";

    private ProfilePassword() { }

    private static KeyStore store() throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        return store;
    }

    static String read(SharedPreferences prefs) {
        String ciphertext = prefs.getString(PASSWORD, null);
        String nonce = prefs.getString(NONCE, null);
        if (ciphertext == null || nonce == null) return "";
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, store().getKey(ALIAS, null),
                new GCMParameterSpec(128, Base64.decode(nonce, Base64.NO_WRAP)));
            return new String(cipher.doFinal(Base64.decode(ciphertext, Base64.NO_WRAP)), StandardCharsets.UTF_8);
        } catch (Exception ignored) {
            return "";
        }
    }

    static void write(SharedPreferences.Editor prefs, String password) throws Exception {
        if (password.isEmpty()) {
            prefs.remove(PASSWORD).remove(NONCE);
            return;
        }
        SecretKey key = (SecretKey) store().getKey(ALIAS, null);
        if (key == null) {
            KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
            generator.init(new KeyGenParameterSpec.Builder(ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build());
            key = generator.generateKey();
        }
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, key);
        byte[] encrypted = cipher.doFinal(password.getBytes(StandardCharsets.UTF_8));
        prefs.putString(PASSWORD, Base64.encodeToString(encrypted, Base64.NO_WRAP))
            .putString(NONCE, Base64.encodeToString(cipher.getIV(), Base64.NO_WRAP));
    }
}
