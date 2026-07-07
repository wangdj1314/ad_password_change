# AD Password Reset - 域账号密码自助修改服务

轻量级 Active Directory 域账号密码自助修改 Web 应用。纯 LDAP 实现，不依赖 IIS / ASP.NET，支持 Docker 一键部署。

## 功能特性

- 两步式密码修改流程：验证身份 → 设置新密码
- 输入后 1.5 秒自动验证当前密码（1.5s 防抖）
- 验证通过前"验证身份"按钮保持禁用状态
- 新密码实时规则检查（长度、复杂度、用户名、连续数字、二次确认）
- 密码强度指示器
- 密码可见/隐藏切换
- 滑动窗口速率限制 + 连续失败自动锁定
- 多域控自动故障转移
- 通过 LDAPS (636) 安全修改密码
- 支持 Docker / Docker Compose / 裸机部署

## 技术栈

- **后端**：Python 3.12 + Flask + ldap3
- **前端**：原生 HTML/CSS/JavaScript（单文件，无框架依赖）
- **认证**：LDAP NTLM Bind（验证）+ LDAPS unicodePwd（修改）
- **部署**：Docker / nginx 反代 / 直接运行

## 项目结构

```
password-reset/
├── config.yaml          # 配置文件（域控地址、bind 凭据、安全策略）
├── app.py               # Flask 后端（LDAP 验证 + 改密 API）
├── requirements.txt     # Python 依赖
├── templates/
│   └── index.html       # 前端页面（Jinja2 模板）
├── static/              # 静态资源目录
├── Dockerfile           # Docker 镜像构建
├── docker-compose.yml   # Docker Compose 编排
└── README.md
```

## 快速开始

### 前置条件

- Active Directory 域控制器（需要开启 LDAPS / 636 端口）
- 一个有域用户搜索和密码重置权限的管理员账号
- Python 3.10+ 或 Docker

### 1. 修改配置

编辑 `config.yaml`，填入你的域环境信息：

```yaml
ldap:
  domain_controllers:
    - 192.168.1.10       # 主域控 IP
    - 192.168.1.11       # 备域控 IP
  domain_fqdn: example.local
  domain_netbios: EXAMPLE
  base_dn: "DC=example,DC=local"
  bind_user: "EXAMPLE\\administrator"
  bind_password: "your-admin-password"
```

**配置说明：**

| 字段 | 说明 |
|------|------|
| `domain_controllers` | 域控 IP 列表，按优先级排列，自动故障转移 |
| `domain_fqdn` | 域完整名称，如 `corp.example.com` |
| `domain_netbios` | NetBIOS 名称，即登录时的前缀（如 `CORP`） |
| `base_dn` | LDAP 搜索基路径，通常由 FQDN 转换而来 |
| `bind_user` | 管理员账号，格式为 `NETBIOS\\用户名` |
| `bind_password` | 管理员密码 |
| `verify_ssl` | LDAPS 证书验证，自签名证书设为 `false` |

### 2. 本地运行

```bash
# 安装依赖
pip install -r requirements.txt

# 启动服务
python app.py
```

访问 `http://localhost:8080`

### 3. Docker 部署

```bash
# 构建镜像
docker build -t ad-password-reset:latest .

# 运行（挂载自定义配置）
docker run -d \
  --name ad-password-reset \
  --restart unless-stopped \
  -p 8080:8080 \
  -v /path/to/config.yaml:/app/config.yaml:ro \
  ad-password-reset:latest
```

或使用 Docker Compose：

```bash
docker compose up -d
```

### 4. 导入预构建镜像

如果收到 `.tar` 镜像文件：

```bash
docker load -i ad-password-reset.tar
docker run -d --name ad-password-reset --restart unless-stopped \
  -p 8080:8080 \
  -v /path/to/config.yaml:/app/config.yaml:ro \
  ad-password-reset:latest
```

### 5. 群晖 NAS (DSM 7.2+)

1. **Container Manager** → 映像 → 新增 → 从文件添加 → 选择 `.tar` 文件
2. 启动容器时配置：
   - **端口**：本地 `8080` → 容器 `8080`（TCP）
   - **存储空间**：选择 `config.yaml` → 挂载路径 `/app/config.yaml` → 只读
3. 确保群晖网络可访问域控的 389 和 636 端口

## nginx 反向代理

```nginx
server {
    listen 443 ssl;
    server_name password.example.com;

    ssl_certificate     /path/to/cert.pem;
    ssl_certificate_key /path/to/key.pem;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

## 安全策略

### 速率限制

- 身份验证：每用户每分钟最多 5 次
- 密码修改：每用户每分钟最多 3 次
- 连续失败 5 次后锁定 10 分钟

以上参数均可在 `config.yaml` 中调整。

### 密码规则（前端实时检查）

- 至少 8 个字符
- 包含大写、小写、数字、特殊字符中的至少 3 类
- 不包含用户名
- 不包含 3 位以上连续数字（如 123、789）
- 两次输入一致

> 最终密码策略由 Active Directory 域策略决定，前端规则仅做辅助提示。

## 工作原理

```
用户输入用户名 + 当前密码
        │
        ▼
  LDAP NTLM Bind（389 端口）── 验证身份
        │
        ▼
  用户输入新密码 + 确认密码
        │
        ▼
  Admin Bind（389）── 搜索用户 DN
        │
        ▼
  Admin LDAPS Bind（636）── 修改 unicodePwd
        │
        ▼
      修改完成
```

## 常见问题

**Q: 提示"无法通过安全通道(LDAPS)连接域控制器"**

域控未启用 LDAPS（端口 636）。需要在域控上安装证书服务或导入 SSL 证书。参考：[Microsoft Docs - LDAP over SSL](https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/enable-ldap-over-ssl-3rd-certification-authority)

**Q: 提示"用户名或密码错误"但密码确认正确**

检查 `config.yaml` 中的 `domain_netbios` 是否与实际域 NetBIOS 名称一致。NTLM 认证需要使用 `NETBIOS\username` 格式。

**Q: Docker 容器内无法连接域控**

确认容器网络可以访问域控 IP 的 389 和 636 端口。如果使用 `docker compose`，确保网络配置允许容器访问域控所在网段。

## License

MIT
