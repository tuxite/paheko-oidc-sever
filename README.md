# Paheko OIDC Server

A lightweight, standards-compliant **OpenID Connect (OIDC)** and **OAuth 2.0** server designed to bridge a self-hosted [Paheko](https://paheko.cloud) instance with external applications like Nextcloud, WordPress, or any OAuth2 client.

Built on PHP 8.1+ using **Slim 4** and **league/oauth2-server**, with OpenID Connect support via **steverhoades/oauth2-openid-connect-server**.

---

## 1. Features & Supported Flows

* **Authorization Code Flow**: The standard flow for web and mobile applications.
* **PKCE Support**: Mandatory for public clients (S256).
* **OIDC Discovery**: Standard `.well-known/openid-configuration` implementation.
* **Self-Provisioning**: Automatic generation of RSA keys and `Config.local.php` on first run.
* **Security Hardening**: Built-in rate limiting, CSRF protection, and strict Security Headers.

---

## 2. Paheko Integration (Required)

This server acts as the technical OIDC provider, but the **business logic and management** reside within Paheko.

### The Paheko OIDC Plugin

To manage clients and user permissions, you **must** install the OIDC plugin on your Paheko instance:

* **Plugin Repository**: [github.com/tuxite/paheko-plugin-oidc](https://github.com/tuxite/paheko-plugin-oidc)

The plugin allows you to register OAuth2 Clients and define which members (based on Paheko searches) are authorized to connect.

### Database Access

The server requires direct **read-only access** to the Paheko SQLite database (usually `/data/association.sqlite`).

* Ensure the PHP user has `read` permissions on the `.sqlite` file and its parent directory.
* Define the path in `Config.local.php` via `PAHEKO_DB_PATH`.

### Real-time Search Refresh (Lazy Refresh)

To ensure that user authorizations are always up-to-date (e.g., if a member's status just changed in Paheko), the server implements a **Lazy Refresh** mechanism.

If the cached search results in the database are older than `SEARCH_REFRESH_TOLERANCE`, the server will trigger a signed background GET request to Paheko.

**Configuration requirement:**
You must define the following in your `Config.local.php`:

* `PAHEKO_REFRESH_URL`: The full URL provided by the Paheko plugin to trigger the refresh.
* `SEARCH_REFRESH_TOLERANCE`: Time in seconds (default `7200`) before considering the search data stale.

The request is secured via an **HMAC-SHA256 signature** to ensure only this OIDC server can trigger a refresh.

## 3. Installation & Quick Start

1. **Clone & Install**:
```bash
git clone github.com/tuxite/paheko-oidc-server paheko-oidc-server
cd paheko-oidc-server
composer install

```

2. **Initialization**:
Launch the server. On the first request, it will automatically:
* Generate a 2048-bit **RSA key pair** in `data/keys/`.
* Create your `Config.local.php`.


3. **Configuration**:
Edit `Config.local.php` to point to your Paheko database:
```php
'PAHEKO_REFRESH_URL'   => 'https://paheko.local/refresh',
'PAHEKO_DATABASE_PATH' => '/path/to/your/paheko/data/association.sqlite',

```

---

## 4. Endpoints

| Endpoint | Method | Description |
| --- | --- | --- |
| `/authorize` | GET/POST | Interactive user login and scope approval. |
| `/token` | POST | Exchanges code/refresh_token for JWTs. |
| `/userinfo` | GET | Returns authenticated user claims (requires Bearer token). |
| `/jwks.php` | GET | Public keys in JWKS format for signature verification. |
| `/.well-known/openid-configuration` | GET | Service discovery metadata. |

### Supported Scopes

* `openid`: Mandatory `sub` (Subject).
* `email`: User's primary email.
* `profile`: Returns `preferred_username`.

---

## 5. Technical Architecture

* **Factories**: `AuthorizationServerFactory` and `ResourceServerFactory` manage OIDC configurations.
* **Repositories**: Custom implementations (e.g., `UserRepository`, `ClientRepository`) interface with the Paheko database views provided by the plugin.
* **Security Layer**:
* **RateLimiter**: Protects `/token` and `/authorize` against brute-force.
* **Strict Headers**: `X-Frame-Options: DENY`, `Content-Security-Policy`, and `no-store` cache headers on sensitive data.

### Directory Structure

```text
/src
    /Database      # Paheko & Server DB logic
    /Repository    # OAuth2 Repository implementations
    /Security      # Logger, Rate limiting and CSRF
/public            # Web entry points (index.php, etc.)
/templates         # Login and Error views

```

---

## 6. Development

To run a local development server:

```bash
php -S localhost:8080 -t public

```
