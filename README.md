# Keycloak federation for UCenter

将 Discuz!/UCenter 用户按需迁移到 Keycloak 的 User Storage SPI 插件。

## 用途与兼容性

- 查询用户名、邮箱或手机号时按需创建本地资料，迁移用户名、邮箱和 `ucenter-uid`；UCenter 1.7.0+ 可选迁移手机号。不自动合并同名独立账号。
- 支持 Discuz!X3.4（UCenter < 1.7.0）和 Discuz!X3.5（UCenter ≥ 1.7.0）。
- 编译和运行插件均需 Java 21 或更高版本；基于 Keycloak 26.8.1 构建，已在 Java 21 + Keycloak 26.8.1 验证主要认证路径。不再支持 Java 17 运行环境。

## 安装

1. 使用 JDK 21 或更高版本执行 `mvn package`，生成 `target/keycloak-federation-ucenter-<版本号>.jar`。可用 `mvn -version` 确认 Maven 使用的 Java 版本。
2. 将插件 JAR 放入 Keycloak 的 `providers/` 目录。本插件为 thin JAR，**不包含 MySQL JDBC 驱动**；运行环境须提供含 `com.mysql.cj.jdbc.Driver` 的 Connector/J JAR，未提供时一并放入 `providers/`。
3. 重启 Keycloak，在管理台 **User Federation → ucenter** 中配置数据库连接及表前缀（Table Prefix，默认 `uc_`）。

JDBC URL 示例：

```text
jdbc:mysql://localhost:3306/ucenter?useSSL=false&serverTimezone=GMT%2B8&characterEncoding=UTF-8
```

## 密码模式

由 **Sync Users to UCenter** 控制，默认关闭：

- **关闭：一次性迁移。** 本地没有密码时验证 UCenter，成功后保存 Keycloak 本地密码；此后仅认本地密码。Keycloak 改密不写回 UCenter，UCenter 改密不影响本地登录。
- **开启：完全同步。** 每次密码登录均验证 UCenter，不保存本地密码；源端改密后旧密码立即失效，源端不可用或用户不存在时拒绝认证。Keycloak 改密写回 UCenter，写回失败则报错。

两种模式均保留联邦链接，迁移后仍须保持该 provider 启用。密码校验按用户记录选择算法：非空 `salt` 使用旧版 MD5，空 `salt` 使用 BCrypt。

## 配置项

- **UCenter version is 1.7.0 or above**：开启时按 1.7.0+ 处理；关闭时自动检测。版本决定手机号字段读取及改密写回格式，不直接决定密码校验算法。
- **启用手机号同步**：读取 UCenter 1.7.0+ 的 `secmobicc/secmobile`，写入 `phoneNumber`，不覆盖用户自行修改的号码。
- **标记手机号已验证**：仅成功验证 UCenter 密码后，将一致的号码标记为已验证。匿名查询和资料迁移不赋予验证状态；未迁移用户须先密码登录或完成独立短信验证，不能仅凭此配置短信直登。
- **标记邮箱已验证**：默认开启，将迁移邮箱标记为已验证；如需用户在 Keycloak 重新验证，请关闭。

## 升级注意事项

- 完全同步不再双写本地密码；旧版本留下的本地密码在下一次密码认证或成功改密时清除。关闭完全同步后，本地无密码的用户在下次成功密码登录时重新建立本地凭据。
- 历史误绑定的手机号及验证标记不会自动清理，升级后需审计受影响账号、撤销错误绑定并重新验证。
- 手机号反查兼容分隔符，但历史格式或不存在的号码可能触发全表扫描。大库建议预先规范化 `secmobicc/secmobile` 并建立号码索引。
- UCenter 与 Keycloak 不属于同一事务：源端改密成功后，若 Keycloak 后续事务失败，无法自动撤销源端修改。
