# 深澜认证协议OpenWrt-Lua版

依据别人的python代码改写的lua版本。使用的是5.3版本，而不是默认的5.1，主要是因为5.1不支持64位整数和位运算，计算时有问题。

使用Lua也是因为这相对轻量,适合Openwrt环境运行。

## 适用范围

|    Srun版本     |    成功院校    | 
| :-------------: | :------------: | 
| V1.18 B20180614 | 河工大（HAUT） |
| V1.18 B20190222 | 哈工深(HITSZ)  |
| V1.18 B20241024 |   深大(SZU)    |

欢迎大伙提供成功案例，[补充在issue中](https://github.com/Raven-L/Srun_Openwrt_Lua/issues/1)。

当然如果发现不成功，也欢迎提出issue。

## 使用

### 依赖

需要 Lua 5.3、curl 和 OpenSSL 命令行工具。在使用 opkg 的 OpenWrt 上，可按需安装 `lua5.3`、`curl` 和 `openssl-util`。

### 配置与运行

将 `src/login.lua` 和配置模板放到同一目录。[下载配置模板](src/login.conf.lua.example)

在该目录下复制模板。

```sh
umask 077
cp login.conf.lua.example login.conf.lua
chmod 600 login.conf.lua
```

编辑 `login.conf.lua`，填入校园网账号和密码。假设浏览器中的登录页地址为 `http://portal.example.edu/srun_portal_pc?ac_id=12&theme=basic2`，对应的配置如下。

```lua
return {
    username = "你的校园网账号",
    password = "你的校园网密码",
    base_url = "http://portal.example.edu",
    ac_id = "12",
}
```

`base_url` 取登录页的协议和主机，若有端口也一并保留。`ac_id` 取登录页查询参数中的值。保存后运行 `lua5.3 login.lua`。

脚本从自身所在目录读取配置。普通运行会先检测网络，遇到 HTTP 重定向时尝试登录。需要手动发起一次认证时，运行 `lua5.3 login.lua --force-login`。

## 感谢

服务相关参考：https://github.com/CHxCOOH/Srun_Openwrt/tree/main

原始的Python代码：https://github.com/huxiaofan1223/jxnu_srun
