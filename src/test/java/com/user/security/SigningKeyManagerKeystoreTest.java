package com.user.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.nimbusds.jose.jwk.JWK;

/**
 * 固定密钥库测试（design D31）。
 *
 * <p>签名密钥此前**每次启动随机生成**——kid 必变，导致：
 * <ul>
 *   <li>网关 JWKS 缓存（300s）在用户中心重启后立刻过期，旧令牌全部验签失败；</li>
 *   <li>多实例部署时各实例 kid 不同，同一客户端令牌在不同实例上行为不一致。</li>
 * </ul>
 *
 * <p>配置密钥库后：kid 由**密钥材料派生**（RFC 7638 指纹），重启不变；
 * 密钥库内其余别名作为历史公钥一并发布（轮换跨重启不丢）。
 */
class SigningKeyManagerKeystoreTest {

    private static final String PASSWORD = "changeit-test";

    @TempDir
    Path tempDir;

    @Test
    @DisplayName("配置密钥库：kid 稳定（重启不变）")
    void kidIsStableAcrossRestarts() throws Exception {
        Path store = createKeyStore("user-center-signing");

        String kidFirst = manager(store).currentKid();
        String kidSecond = manager(store).currentKid();

        assertThat(kidFirst)
                .as("同一密钥库两次启动的 kid 必须一致")
                .isEqualTo(kidSecond);
        assertThat(kidFirst).as("kid 不得为空").isNotBlank();
    }

    @Test
    @DisplayName("配置密钥库：kid 由密钥材料派生（不同密钥 → 不同 kid）")
    void kidIsDerivedFromKeyMaterial() throws Exception {
        Path storeA = createKeyStore("user-center-signing");
        Path storeB = createKeyStore("other-alias");

        String kidA = new SigningKeyManager(storeA.toString(), PASSWORD,
                "user-center-signing", PASSWORD).currentKid();
        String kidB = new SigningKeyManager(storeB.toString(), PASSWORD,
                "other-alias", PASSWORD).currentKid();

        assertThat(kidA)
                .as("不同密钥材料必须得到不同 kid")
                .isNotEqualTo(kidB);
    }

    @Test
    @DisplayName("配置密钥库：其余别名作为历史公钥一并发布（轮换跨重启不丢）")
    void publishesOtherAliasesAsRetiredKeys() throws Exception {
        Path store = createKeyStore("user-center-signing");
        createKeyStoreInto(store, "user-center-signing-prev");

        SigningKeyManager keyManager = manager(store);
        List<JWK> keys = keyManager.signingJwkSet().getKeys();

        assertThat(keys).as("当前钥 + 历史公钥").hasSize(2);
        assertThat(keys).anyMatch(key -> key.getKeyID().equals(keyManager.currentKid()));
        assertThat(keys).anyMatch(key -> !key.getKeyID().equals(keyManager.currentKid()));
        assertThat(keyManager.signingJwkSet().toPublicJWKSet().getKeys())
                .as("对外发布的是公钥投影（无私钥材料）")
                .allMatch(key -> !key.isPrivate());
    }

    @Test
    @DisplayName("未配置密钥库：仍随机生成（开发期行为不变）")
    void generatesRandomKeyWithoutKeyStore() {
        assertThat(new SigningKeyManager().currentKid())
                .isNotEqualTo(new SigningKeyManager().currentKid());
    }

    /**
     * 以指定别名构造密钥管理器。
     *
     * @param store 密钥库文件
     * @return 密钥管理器
     */
    private SigningKeyManager manager(Path store) {
        return new SigningKeyManager(store.toString(), PASSWORD,
                "user-center-signing", PASSWORD);
    }

    /**
     * 生成只含一个别名的密钥库。
     *
     * @param alias 别名
     * @return 密钥库文件路径
     * @throws Exception 生成失败
     */
    private Path createKeyStore(String alias) throws Exception {
        Path store = tempDir.resolve(alias + "-" + System.nanoTime() + ".p12");
        createKeyStoreInto(store, alias);
        return store;
    }

    /**
     * 用 JDK keytool 生成 PKCS12 密钥库并写入一个别名。
     *
     * @param store 密钥库文件路径
     * @param alias 别名
     * @throws Exception 生成失败
     */
    private void createKeyStoreInto(Path store, String alias) throws Exception {
        Path keytool = Paths.get(System.getProperty("java.home"), "bin", "keytool");
        Process process = new ProcessBuilder(keytool.toString(),
                "-genkeypair",
                "-alias", alias,
                "-keyalg", "RSA",
                "-keysize", "2048",
                "-sigalg", "SHA256withRSA",
                "-dname", "CN=" + alias + ", OU=user-center, O=dubhe",
                "-keystore", store.toString(),
                "-storetype", "PKCS12",
                "-storepass", PASSWORD,
                "-keypass", PASSWORD,
                "-validity", "3650")
                .redirectErrorStream(true)
                .start();
        String output = new String(process.getInputStream().readAllBytes());
        assertThat(process.waitFor(120, TimeUnit.SECONDS))
                .as("keytool 生成密钥库失败：%s", output)
                .isTrue();
        assertThat(Files.exists(store)).isTrue();
    }
}
