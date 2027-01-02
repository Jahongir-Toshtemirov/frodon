Fixes the one bug from the v0.4 external review.

## Fixed
- `detect exposure` regex required the colon to touch the value quote ("secret":"v"). Pretty-printed responses — Python json.dumps and every other formatter emit "secret": "v" — were invisible to the detector. The regex now tolerates whitespace after the colon.

## Locked
- The test suite now serves the exact pretty-printed leaking format, so this regression cannot return untested.
