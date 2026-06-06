# Security Specification - Review System

## Data Invariants
- A review must have a location, image URL, and creation timestamp.
- A review created by an authenticated user must store their `userId`.
- The `userId` in the document must match the authenticating user's UID.
- `createdAt` must be the server time.

## The "Dirty Dozen" Payloads
1. **Unauthenticated Write**: Attempt to create a review without being logged in. (Expected: Denied)
2. **Identity Spoofing**: Logged in as User A, but setting `userId` to User B. (Expected: Denied)
3. **Ghost Fields**: Adding extra fields like `isAdmin: true` to a review. (Expected: Denied)
4. **Invalid Rating**: Setting a rating of 100. (Expected: Denied)
5. **Missing Required Fields**: Creating a review without `location`. (Expected: Denied)
6. **Malicious Image URL**: Setting a very long string as `imageUrl`. (Expected: Denied)
7. **Bypassing Server Time**: Setting `createdAt` to a past date manually. (Expected: Denied)
8. **Unauthorized Update**: User B trying to edit User A's review. (Expected: Denied)
9. **Illegal ID**: Attempting to use a non-alphanumeric document ID. (Expected: Denied)
10. **Blanket List Read**: (If rules allow only owner-read of PII) - No PII here yet, but general read is public.
11. **Resource Exhaustion**: Sending 1MB of text in `comment`. (Expected: Denied)
12. **Status Shortcutting**: (Not applicable yet as no status).

## Security Rules Plan
- Public read for `trips`, `fleet`, `settings`.
- `trips` create: `isSignedIn() && isValidTrip(incoming()) && incoming().userId == request.auth.uid`.
- `trips` update: `isSignedIn() && existing().userId == request.auth.uid && isValidTrip(incoming())`.
- `trips` delete: `isSignedIn() && existing().userId == request.auth.uid`.
