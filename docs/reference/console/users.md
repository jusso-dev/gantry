# Users

> Route: `/admin/users` (single sign-on: `?tab=sign-on`) · Source: `frontend/src/pages/UsersPage.tsx`, `frontend/src/components/{AccountDialog,SingleSignOn}.tsx` · Access: administrators only

## Purpose and access

Create, change, and delete accounts, and let people sign in through your identity provider. Others do not see the page in the menu, and get **Access restricted** if they open its address.

If the server needs a second factor (`GANTRY_REQUIRE_MFA`) and you did not use one, the page says "Sign in with a second factor to change accounts.", and accounts cannot be changed.

## Accounts

| Column | Content |
| --- | --- |
| **Username** | With **Disabled** if the account is not active |
| **Name** | And the email address |
| **Clearance** | The highest marking that they can see |
| **Roles** | `Administrator`, `Approver`, `Auditor`, or `Analyst` for none of these. Hover for all roles that are stored. |
| **Signs in with** | `Password and code`, `Password only`, or `Single sign-on` |
| **Last sign-in** | `Never` if they have not signed in yet |

### Create an account

1. On the tab **Accounts**, click **Create user**.
2. Enter a **Username**. Its spelling cannot be changed later, and the name of a deleted account cannot be used again.
3. Enter a **Name** and **Email** if you like. Without a name, the username is shown.
4. Choose the **Clearance**. They cannot see anything that has a higher marking.
5. Tick the roles that they need:

   | Role | What it allows |
   | --- | --- |
   | **Administrator** | Change every setting and account, and review transfers |
   | **Approver** | Approve or reject transfers that somebody else submitted |
   | **Auditor** | See all transfers and, with the highest clearance, the audit log. Not approve. |

   Without any of these, they are an analyst: they can submit files and see what their clearance allows.
6. Enter a **First password**, and give it to them in a safe way. **Ask for a new password at first sign-in** is ticked: until they have chosen one, they can do nothing else.
7. Click **Create user** at the end of the form.

### Edit an account

Click the pencil. **New password (optional)** can stay empty.

- **Reset**, next to **Two-factor authentication**, is for somebody who lost their device. Check first that it is really them who is asking. They are signed out, their API keys are deleted, and they can sign in with only their password until they set it up again.
- Untick **Account is active** to keep somebody out. Their files and history stay. When they try to sign in, Gantry says that the username or password is wrong.
- Your own account only has the name and email here, so that nobody locks themselves out. Change your password on [Account](account.md).

If a change takes something away or sets a password, Gantry asks first (**Save and sign out**): they are signed out everywhere, their API keys are deleted, their share links stop working, and workflows that they made are turned off.

The last active administrator cannot lose the role: `This is the only active administrator; promote another user first`.

### Delete an account

Click the bin, then **Delete user**. They are signed out, and their API keys stop working. It cannot be undone, and the username can never be used again. You cannot delete your own account.

### Not on this page

Clearances with caveats or groups, and the groups of a user. Set them through the API as an administrator, for example with `POST /api/v4/user/{username}` and `{"classification": "SECRET//REL AUS, NZ"}`. Only the fields that you send change.

## Single sign-on

People can sign in with Entra ID, Okta, Keycloak, or any other provider that has OpenID Connect. The table has the providers, whether they make new accounts, and whether their second factor is trusted.

### Add a provider

1. Register Gantry with your provider as a web application. The redirect address is `https://<your-gantry-host>/api/v4/auth/oidc/callback`.
2. Put the client secret in an environment variable of the server whose name starts with `GANTRY_OIDC_`, and restart Gantry.
3. Click **Add provider** and fill in the form:

   | Field | What to enter |
   | --- | --- |
   | **Name** | The button on the sign-in page has this name. The ID is made from it. |
   | **Issuer URL** | For Entra ID, `https://login.microsoftonline.com/<tenant ID>/v2.0`. The provider's other addresses are looked up from it. |
   | **Entra tenants that may sign in** | Only there for an address that is for people of every tenant, such as one with `/common/` or `/organizations/`. Without a tenant ID here, nobody can sign in. |
   | **Client ID** | From the provider |
   | **Variable with the client secret** | The name of the variable, not the secret. When you edit a provider, leave this empty to keep the one it has. |
   | **Create an account when someone first signs in** | While this is off, only people who have used the provider before can sign in with it. A new account gets the lowest clearance unless a group says otherwise. |
   | **This provider always asks for a second factor** | Tick this only if it does so for everyone, because Gantry cannot check. Entra ID needs it: it does not tell Gantry about the second factor. |
   | **People can sign in with this provider** | Whether its button is on the sign-in page |

4. Open **Roles and clearance from groups** if your provider sends groups. Each row has a group and its roles (such as `approver, admin`) or its clearance. For Entra ID, enter the object IDs of the groups. If there are any rows, they set roles and clearance again at each sign-in. **Claim that has the groups** is `groups` unless your provider calls it something else.
5. **More settings** has the redirect address, the protocol, and the scopes. Some providers, such as Okta, need the scope `groups`. Entra ID refuses it; add a groups claim to the app registration instead.
6. Click **Save**, sign out, and try the button on the sign-in page.

If it does not work, the reason is in the audit log on [System status](status.md#audit-log): `auth.oidc.authorize` if the page of the provider did not open, and `auth.oidc.callback` if it did.

The bin asks first. Before you delete a provider, make sure that an administrator can sign in with a password.

SAML does not work any more. A provider that an older version saved with it says so in the table.

## API

- `GET /api/v4/user/list`, `GET`, `POST`, `DELETE /api/v4/user/{username}`: accounts. With `create_only: true`, an existing account is not changed (`409`).
- `DELETE /api/v4/user/{username}/mfa`: reset the second factor
- `GET /api/v4/auth/sso/providers`, `PUT`, `DELETE /api/v4/auth/sso/providers/{id}`: providers

An API key needs the `E` permission of an administrator for these.
