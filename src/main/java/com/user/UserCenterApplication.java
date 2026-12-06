package com.user;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.cloud.client.discovery.EnableDiscoveryClient;

/**
 * 用户中心启动类（平台唯一 OpenID Provider / Authorization Server）。
 *
 * <p>服务名 {@code dubhe-user-center}，端口 18090，经 Nacos 注册供 DubheHub 网关 discovery 消费。
 */
@SpringBootApplication
@EnableDiscoveryClient
public class UserCenterApplication {

    public static void main(String[] args) {
        SpringApplication.run(UserCenterApplication.class, args);
    }
}
