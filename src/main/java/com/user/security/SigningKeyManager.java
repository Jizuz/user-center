package com.user.security;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.UUID;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;

/**
 * 签名密钥管理（spec: oidc-user-center「公钥与协议端点自描述发布」）。
 *
 * <p>承担两件事：
 * <ol>
 *   <li>持有**当前签发用**私钥（仅用户中心持有，公钥经 JWKS 发布）；</li>
 *   <li>轮换期间**并存**新旧公钥——新钥签发、旧钥验签（design §存储设计「双 kid 轮换」）。</li>
 * </ol>
 *
 * <p>私钥材料永不离开本类：JWKS 只发布 {@code toPublicJWK()} 的结果。
 *
 * <p><b>固定密钥库</b>（design D31）：配置密钥库后，签发用私钥从密钥库加载，
 * {@code kid} 由**密钥材料派生**（RFC 7638 指纹）——重启不变、多实例一致；
 * 密钥库内其余别名作为历史公钥一并发布（轮换跨重启不丢）。
 * 未配置密钥库时按开发期行为随机生成（每次启动新 kid）。
 */
public class SigningKeyManager {

    /** 密钥用途：签名。 */
    private static final String KEY_USE_SIGNATURE = "sig";

    /** 密钥算法：RS256。 */
    private static final JWSAlgorithm ALGORITHM = JWSAlgorithm.RS256;

    /** 密钥长度（位）。 */
    private static final int KEY_SIZE = 2048;

    /** 当前签发用密钥对。 */
    private volatile RSAKey currentKey;

    /** 轮换期间保留的历史公钥（仅供验签，JWKS 一并发布）。 */
    private final List<JWK> retiredKeys = new ArrayList<>();

    /** 是否由固定密钥库托管（决定能否运行时轮换）。 */
    private boolean keyStoreManaged;

    /**
     * 构造并生成一把新的签名密钥（开发期：每次启动随机生成）。
     */
    public SigningKeyManager() {
        this.currentKey = generateKey();
    }

    /**
     * 从**固定密钥库**加载签发密钥。
     *
     * <p>kid 由密钥材料派生（RFC 7638 指纹）——重启不变；密钥库内其余别名
     * 作为历史公钥一并发布（旧令牌验签用）。
     *
     * @param keystorePath 密钥库文件路径（PKCS12 / JKS）
     * @param keystorePassword 密钥库口令
     * @param alias 签发用别名
     * @param keyPassword 密钥口令（空则同密钥库口令）
     */
    public SigningKeyManager(String keystorePath, String keystorePassword,
                             String alias, String keyPassword) {
        char[] storePassword = toPassword(keystorePassword);
        char[] secretPassword = toPassword(
                keyPassword == null || keyPassword.isBlank() ? keystorePassword : keyPassword);
        KeyStore keyStore = loadKeyStore(keystorePath, storePassword);
        this.currentKey = loadKey(keyStore, alias, secretPassword);
        this.keyStoreManaged = true;
        // 其余别名 → 历史公钥（轮换跨重启不丢）
        try {
            Enumeration<String> aliases = keyStore.aliases();
            while (aliases.hasMoreElements()) {
                String other = aliases.nextElement();
                if (!other.equals(alias) && keyStore.isKeyEntry(other)) {
                    this.retiredKeys.add(loadKey(keyStore, other, secretPassword).toPublicJWK());
                }
            }
        } catch (Exception e) {
            throw new IllegalStateException("枚举密钥库别名失败", e);
        }
    }

    /**
     * 加载密钥库（优先 PKCS12，回退 JKS）。
     *
     * @param path 密钥库文件路径
     * @param password 密钥库口令
     * @return 密钥库
     */
    private static KeyStore loadKeyStore(String path, char[] password) {
        try {
            KeyStore keyStore = KeyStore.getInstance("PKCS12");
            try (InputStream in = Files.newInputStream(Path.of(path))) {
                keyStore.load(in, password);
            }
            return keyStore;
        } catch (Exception pkcs12Failure) {
            try {
                KeyStore keyStore = KeyStore.getInstance("JKS");
                try (InputStream in = Files.newInputStream(Path.of(path))) {
                    keyStore.load(in, password);
                }
                return keyStore;
            } catch (Exception jksFailure) {
                throw new IllegalStateException(
                        "加载密钥库失败（PKCS12/JKS 均不可用）：" + path, pkcs12Failure);
            }
        }
    }

    /**
     * 从密钥库读取一条密钥条目，构造带**确定性 kid** 的签名密钥。
     *
     * @param keyStore 密钥库
     * @param alias 别名
     * @param keyPassword 密钥口令
     * @return 签名密钥
     */
    private static RSAKey loadKey(KeyStore keyStore, String alias, char[] keyPassword) {
        try {
            PrivateKey privateKey = (PrivateKey) keyStore.getKey(alias, keyPassword);
            Certificate certificate = keyStore.getCertificate(alias);
            if (privateKey == null || certificate == null) {
                throw new IllegalStateException("密钥库条目不存在或无私钥/证书：" + alias);
            }
            RSAKey key = new RSAKey.Builder((RSAPublicKey) certificate.getPublicKey())
                    .privateKey((RSAPrivateKey) privateKey)
                    .keyUse(KeyUse.SIGNATURE)
                    .algorithm(ALGORITHM)
                    .build();
            // kid 由公钥材料派生（RFC 7638 指纹）→ 重启不变、多实例一致
            return new RSAKey.Builder(key).keyID(key.computeThumbprint().toString()).build();
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("读取密钥库条目失败：" + alias, e);
        }
    }

    /**
     * 口令转字符数组（空口令 → 空数组）。
     *
     * @param plain 明文口令
     * @return 字符数组
     */
    private static char[] toPassword(String plain) {
        return plain == null ? new char[0] : plain.toCharArray();
    }

    /**
     * 生成一把 RSA 签名密钥（带 kid 与算法标识）。
     *
     * @return 签名密钥
     */
    private static RSAKey generateKey() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(KEY_SIZE);
            KeyPair keyPair = generator.generateKeyPair();
            return new RSAKey.Builder((RSAPublicKey) keyPair.getPublic())
                    .privateKey((RSAPrivateKey) keyPair.getPrivate())
                    .keyUse(KeyUse.SIGNATURE)
                    .algorithm(ALGORITHM)
                    .keyID(UUID.randomUUID().toString())
                    .build();
        } catch (Exception e) {
            throw new IllegalStateException("生成签名密钥失败", e);
        }
    }

    /**
     * 当前签发用密钥的 kid。
     *
     * @return kid
     */
    public String currentKid() {
        return currentKey.getKeyID();
    }

    /**
     * 当前签发用密钥（含私钥，仅内部使用）。
     *
     * @return 签名密钥
     */
    public RSAKey currentKey() {
        return currentKey;
    }

    /**
     * 轮换签名密钥：当前密钥转为历史（继续验签），新密钥用于签发。
     *
     * <p>轮换后 JWKS 同时发布新旧两把公钥——验签方可自行获取，无需人工分发。
     */
    public synchronized void rotate() {
        if (keyStoreManaged) {
            // 固定密钥库模式下密钥材料必须落库——运行时换一把随机密钥会在重启后丢失，
            // 旧令牌既无法验签也无法续期。改为：在密钥库中新增别名并重启（历史公钥随之发布）。
            throw new UnsupportedOperationException(
                    "固定密钥库模式不支持运行时轮换：请在密钥库中新增别名并重启（历史公钥会自动发布）");
        }
        // 历史密钥只留公钥——旧令牌验签用不着私钥，也不该再持有
        retiredKeys.add(currentKey.toPublicJWK());
        currentKey = generateKey();
    }

    /**
     * 签名用密钥集（当前私钥 + 历史公钥）。
     *
     * <p>当前密钥含私钥——JWT 签名需要它。**对外发布**由 AS 的
     * {@code NimbusJwkSetEndpointFilter} 负责：其 {@code jwkSet.toString()}
     * 只输出公钥材料，私钥不会外泄。
     *
     * @return 密钥集
     */
    public JWKSet signingJwkSet() {
        List<JWK> keys = new ArrayList<>();
        keys.add(currentKey());
        keys.addAll(retiredKeys);
        return new JWKSet(keys);
    }
}
