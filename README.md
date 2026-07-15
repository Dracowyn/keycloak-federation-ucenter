# Keycloak federation for UCenter
Keycloak UCenter用户同步插件

## 说明
- 可以将ucenter的用户异步迁移到keycloak（但是只会合并账号基础信息）
- 只会在用户第一次使用Discuz原账号密码登录Keycloak时同步用户信息，后续不会再同步。
- 默认迁移用户名、邮箱、密码以及UCenter-uid；UCenter 1.7.0+（Discuz!X3.5）可选同步手机号，其它信息不会迁移。
- 兼容Discuz!X3.4（UCenter低于1.7.0）和Discuz!X3.5（UCenter 1.7.0及以上）

## 运行环境
- Java 17
- Keycloak 26.x.x（理论上兼容17到最新版，当前基于26.5.2构建与测试）

## 打包方法
执行```mvn package```即可打包，打包后的jar文件在target目录下。

## 配置方法
1. 打包完成后将target目录下keycloak-federation-ucenter-版本号.jar复制进keycloak根目录下的providers目录。
2. 重启Keycloak
3. 在Keycloak的后台中添加User Federation，选择ucenter，填写好UCenter所在数据库信息（JDBC URL参考：```jdbc:mysql://localhost:3306/ucenter?useSSL=false&serverTimezone=GMT%2B8&characterEncoding=UTF-8&autoReconnect=true```）
注意修改Table Prefix，此为UCenter表前缀。

### 可选配置项
- **UCenter version is 1.7.0 or above**：UCenter 1.7.0+（Discuz!X3.5）请开启，密码校验将走 BCrypt。
- **启用手机号同步**：从 UCenter 1.7.0+ 的 secmobicc/secmobile 字段读取手机号，写入用户的 phoneNumber 属性。
- **标记手机号已验证**：将同步的手机号标记为已验证（phoneNumberVerified 设为 true）。手机号直登（短信/手机号+密码登录未迁移用户）依赖该配置开启；关闭时插件绝不会把手机号标记为已验证，未验证用户无法用手机号直登。
- **标记邮箱已验证**：将迁移用户的邮箱标记为已验证（emailVerified 设为 true），默认开启以保持历史行为。UCenter/Discuz 未必验证过邮箱，如需用户在 Keycloak 重新验证请关闭。
- **Sync Users to UCenter**：开启后为双向同步。在 Keycloak 侧修改密码会写回 UCenter 数据库，同时本地凭据也会同步更新（双写）；用户在 UCenter/Discuz 侧改密后，下次用新密码登录 Keycloak 时本地凭据自动刷新。
