# Password recovery setup

The existing Flask users and tokens are preserved. Deploy the non-destructive
Alembic migration using the existing `flask db upgrade` build command.

Set the following **backend-only** environment variables in Render's dreamzyapi
service (never put the key in the React frontend or Git):

- `RESEND_API_KEY`: a Resend sending-only key scoped to your verified domain.
- `PASSWORD_RESET_FROM`: e.g. `Dreamzy <recovery@your-verified-domain>`.

Disable email click tracking on recovery messages at the sending domain;
links carry a token in the URL fragment. The production link points to the
existing Dreamzy frontend at https://dreamzy.onrender.com/reset-password.

The request is rate limited using PostgreSQL (three requests per normalized
address and 100 overall per 15 minutes). A bounded in-process mail worker
keeps recipient lookup and email delivery out of the request response; a
process restart may drop pending mail, in which case the user can retry.
Reset credentials are random, stored only as hashes, expire after 30 minutes,
and are invalidated by successful redemption, a password/email change, or
a newer request. Successful redemption revokes the existing bearer token.

After deploying: create an expendable account on Dreamzy, request a reset,
open its delivered email, choose a new password, verify old login and old
session no longer work, then verify the new login. Do not test against
another user's account.
