# SHADOWNET GLOBAL — Phase 1 foundation

This repository began empty. It now contains the first backend and administrator-console foundation, not a finished VPN/security ecosystem. Real data is used for the implemented administrator/device/enrollment operations; the console explicitly labels missing capabilities instead of showing mock metrics.

## Stack and local setup

- Node.js 20 or later, npm, and MongoDB.
- Copy `.env.example` to `.env` and set `MONGODB_URI`, a random `JWT_SECRET` (at least 32 characters), and the organization name.
- On the first start only, set `BOOTSTRAP_ADMIN_EMAIL` and a `BOOTSTRAP_ADMIN_PASSWORD` of at least 14 characters. Remove both bootstrap values after the first administrator is created.
- Set `ANDROID_DOWNLOAD_URL` only to a trusted HTTPS distribution location once a signed Android build exists.
- Run `npm install`, `npm test`, `npm run check`, and `npm start`.
- Open `http://localhost:3000`. The same-origin server serves the administrator frontend, API, and Socket.IO endpoint.

For production, use HTTPS, set `NODE_ENV=production` and `COOKIE_SECURE=true`, set a real public HTTPS base URL, use a MongoDB replica set/managed deployment with access control and encrypted storage, and put the service behind a correctly configured TLS reverse proxy. Do not expose MongoDB or privileged host commands. Enrollment URLs are bearer credentials: avoid putting them in analytics, referrer headers, shell history, or access logs; send them only to the intended user.

## Implemented foundation

- Express API with Helmet, request-size bounds, Zod request validation, and rate-limited login/enrollment endpoints.
- Administrator records use Argon2id password hashes. Login uses email and password and issues a 15-minute HttpOnly, SameSite=Strict cookie. Production requires Secure cookies. MFA is not implemented; password-only sign-in is a security downgrade from the original requirement.
- Role-checked administrator routes, issuer-administrator-scoped device/invitation queries, and administrator audit records for login, invitation, revoke, logout, and successful enrollment operations. A separate tenant/account model and multi-admin assignment are not yet implemented.
- Cryptographically random 256-bit enrollment URLs; only SHA-256 token hashes are stored. Invitations expire, are single-use, and can be revoked. Enrollment proves possession of a submitted public key by challenge signature and detects duplicate registered keys.
- Responsive vanilla HTML/CSS/JS admin console with separate pages for overview, devices, support, app inventory, media, VPN, DNS, security/audit, enrollment, administrators, and settings; real API-backed overview, device list/search/revocation, enrollment lifecycle, audit browsing, profile and persisted settings; live Socket.IO events; and dark/light themes. Service pages requiring the missing Android client or VPN/DNS gateways disclose those dependencies and never invent records.
- Link landing page identifies the requesting administrator, expiry, and trusted download URL when configured. It explicitly explains that a browser link cannot silently install an app or grant Android permissions.
- Initial Mongoose schemas and indexes for administrators, devices, invitations, and audit records.

## Delivery status — honest feature matrix

Status applies to source code in this repository; “PASS” means the named source-level check is implemented and covered by a local test/check, not production-certified operation.

| Area | Status | Notes |
|---|---|---|
| Backend project foundation | PASS | Syntax and unit tests run locally; live MongoDB/integration verification remains necessary. |
| Admin password-only login | PASS | Argon2id hashing/verification has unit tests; HTTP login integration and recovery/session revocation are not tested/implemented. MFA is NOT IMPLEMENTED. |
| Admin overview, device list/search/revoke | PASS | Real Mongo-backed API paths implemented; UI/API integration requires a running MongoDB. |
| Admin audit browser and platform settings | PASS | Administrator-scoped audit read and owner-only settings persistence implemented; configured service integrations remain unapplied. |
| Admin navigation/page coverage | PASS | All 11 sidebar routes have a dedicated view; support, inventory, media, VPN, and DNS pages honestly describe their missing data services. |
| Enrollment invitation lifecycle | PASS | Create, inspect, revoke, expiry/single-use checks and device-key proof source implemented; physical client/integration flow untested. |
| Enrollment ownership verification | NOT IMPLEMENTED | Invitation authorization and key-possession proof exist; independent human/device ownership verification is not established. |
| Socket.IO administrator isolation | PASS | Admin-room scoping is implemented; cross-account integration test is still required. |
| Online/offline, VPN, gateway, DNS health/activity | NOT IMPLEMENTED | Not inferred or populated with fake data. |
| Kotlin Android client / APK / WireGuard / Keystore integration | NOT IMPLEMENTED | No Android toolchain is installed in this environment and no client source exists yet. |
| DNS-over-TLS, DNS-over-HTTPS, filtering | NOT IMPLEMENTED | No DNS service/configuration/deployment exists. |
| Media, app inventory, remote support, notifications | NOT IMPLEMENTED | No Android or backend modules exist. |
| Admin/RBAC management, audit browser, refresh/recovery | NOT IMPLEMENTED | Initial roles gate selected actions; no account-management UI, MFA enrollment/recovery, refresh tokens, or audit viewer. |
| Deployments, encrypted backups, monitoring, security audit | NOT IMPLEMENTED | No VPS scripts, production runbook, physical-device testing, or completed security audit. |

## API notes

- `GET /api/health`, `GET /api/ready`
- `POST /api/auth/login` JSON `{ "email", "password" }`; `GET /api/auth/me`; `POST /api/auth/logout`
- Authenticated: `GET /api/admin/overview`, `GET /api/admin/devices?q=...`, `POST /api/admin/devices/:id/revoke`, `GET /api/admin/enrollments`, `POST /api/admin/enrollments` JSON `{ "expiresInHours": 24 }`, `POST /api/admin/enrollments/:id/revoke`
- Public invitation information: `GET /api/enroll/:token`; enrollment key proof endpoints: `POST /api/enroll/:token/challenge` JSON `{ "publicKey", "name", "model", "androidVersion" }` and `POST /api/enroll/:token/complete` JSON `{ "signature" }` (base64 signature over the UTF-8 challenge using the submitted private key).
- Socket.IO server emits administrator-room-scoped `device:enrolled`, `device:updated`, `enrollment:created`, and `enrollment:revoked` events after authenticated session-cookie verification.

The enrollment challenge endpoint currently accepts PEM public-key encodings and checks the submitted key family. A production Android app must define and test its exact Android Keystore key format/signature algorithm before enrollment is treated as interoperable. TLS is mandatory outside local development.# shadownet
