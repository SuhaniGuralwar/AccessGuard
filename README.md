# AccessGuard: Identity and Access Management System

A small REST API showing authentication, role-based access control, account lockout and audit logging.
Built with Node.js, Express, SQLite, bcrypt and JWT.

## Run
Needs Node.js 22.13 or later.

    npm install
    npm test
    ADMIN_PASSWORD='choose-a-strong-one' npm start

Windows PowerShell: `$env:ADMIN_PASSWORD='choose-a-strong-one'; npm start`

## API
| Method | Path | Who |
|---|---|---|
| POST | /register, /login | Anyone |
| GET | /profile | Any logged-in user |
| GET | /audit | Admin, Auditor |
| PUT | /users/:username/role | Admin |

## Requirements and design
- Least privilege: new accounts get the User role only.
- Passwords are stored as bcrypt hashes.
- Tokens expire after 1 hour; roles are checked in the database on each request.
- 5 failed logins lock an account for 15 minutes.

## Testing
`npm test` covers missing tokens, denied access, role change and lockout.

## Known risks and next steps
- No HTTPS: run locally only, or put it behind a TLS proxy.
- No rate limiting by IP; lockout can be abused to lock out a real user.
- No MFA or LDAP / Active Directory login yet.
- Without JWT_SECRET, a restart signs everyone out.
