# canary

**Has your password leaked? Check it without ever sending it.**

canary checks passwords against more than a billion leaked ones from
[Have I Been Pwned](https://haveibeenpwned.com/Passwords), using
*k-anonymity*: only the first 5 characters of the password's SHA-1 hash
leave your device. It comes as a web page and a command-line tool, both with
zero dependencies.

**Live demo:** `https://zetatg.github.io/canary/`

![canary screenshot](docs/screenshot.png)

## How it works

```
"password" ──SHA-1──► 5BAA6 1E4C9B93F3F0682250B6CF8331B7EE68FD8
                      ─────
                        │ only this is sent
                        ▼
            api.pwnedpasswords.com/range/5BAA6
                        │ ~800 leaked suffixes + random padding
                        ▼
      your device searches the list for 1E4C9B93…  ──►  seen 9,545,824 times
```

1. Your device hashes the password with SHA-1.
2. Only the first 5 hex characters (the *prefix*) are sent.
3. The service replies with every leaked hash that shares that prefix,
   hundreds of them, padded with fake entries so even the response size
   gives nothing away.
4. Your device looks for the rest of the hash in that list.

The service never sees your password or your full hash, and canary stores
and logs nothing.

## Web version

Open the live demo, or run it locally:

```bash
git clone https://github.com/zetatg/canary.git
cd canary
python -m http.server 8000
```

then open <http://localhost:8000>. (The page uses JavaScript modules, so
opening `index.html` directly won't work.)

## Command-line version

Python 3.9+, standard library only.

```bash
python canary.py              # type passwords (hidden), Enter on empty line to quit
python canary.py -f list.txt  # check every line of a file
```

```
$ python canary.py
Type a password to check (hidden). Press Enter on an empty line to quit.
>
LEAKED  seen 9,545,824 times: never use it
>
OK      not found in any known breach
```

File mode prints **line numbers, never passwords**, and exits with code 1 if
anything leaked, so it works in scripts. Delete the file when you're done.

## If a password is found

- Change it everywhere you used it, starting with email and banking.
- Use a different random password for every account, kept in a password
  manager. [haystack](https://github.com/zetatg/haystack) generates them.
- Turn on two-factor login with an authenticator app or passkey.

"Not found" doesn't make a password strong. It only means it isn't in a
known breach yet.

## Project layout

| File | Purpose |
| --- | --- |
| `pwned.js` | Hashing, lookup and matching for the web page (no DOM, unit-tested) |
| `app.js`, `index.html`, `style.css` | The web page |
| `canary.py` | Command-line tool |
| `test/` | Tests for both |

## Tests

```bash
node --test                          # web logic
python -m unittest discover test     # command-line tool
```

The tests mock the API, so they run offline.

## Credits

Breach data from [Have I Been Pwned](https://haveibeenpwned.com/) by Troy
Hunt, licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

## License

[MIT](LICENSE)
