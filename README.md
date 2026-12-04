# StudyTrack: deployment notes

## Environment variables (set in Netlify: Site settings > Environment variables)

| Name | Required | Purpose |
|---|---|---|
| `MONGODB_URI` | yes | MongoDB Atlas connection string |
| `MONGODB_URI2` | no | Overflow database; read-only merge on list requests |
| `ADMIN_PASSWORD` | yes | Password for the primary admin account (username `admin-capro`) |

Set `ADMIN_PASSWORD` to a long random value. It is never sent to the browser.

## First run

1. Deploy the site.
2. Log in as admin with `admin-capro` and the `ADMIN_PASSWORD` value.
3. Create teacher and institute accounts from the admin dashboard. Students sign up themselves.

There are no demo accounts. The old demo passwords were in the page source and have been removed.

## Where data lives

- MongoDB Atlas holds all data: users, submissions, syllabus, notifications, everything. The browser loads it on each page load and keeps it in memory only; nothing is saved to the browser's storage except:
  - `st_token` (login session token): `sessionStorage` normally, or `localStorage` if "stay logged in" is ticked. Removed on logout.
  - `st_theme` (light/dark preference only).
- PDF reports are generated in the browser and downloaded; they are not stored anywhere.

## Known limits

- Any logged-in student or teacher can still create or edit records in general collections such as submissions and enrollments. Only the user and admin collections are restricted.
- Login is rate-limited: 5 failed attempts lock a username for 15 minutes, and 30 failed attempts from one IP lock that IP for 15 minutes. Someone can deliberately lock out a real user by guessing their username; that is accepted as the trade-off.
- Forgot-password is disabled; users must ask the admin to reset it.
- Sessions last 8 hours and are stored in MongoDB as hashes.
