package com.user.security;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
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

    /**
     * 构造并生成一把新的签名密钥。
     */
    public SigningKeyManager() {
        this.currentKey = generateKey();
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
