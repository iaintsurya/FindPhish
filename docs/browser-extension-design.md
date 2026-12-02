# A browser extension for FindPhish

This is a design, not an implementation. It was written down because the
idea is good and the obvious way of doing it is not.

The short version: an extension that shows a warning before a suspicious
link opens needs somewhere to ask a question. The question is "is this link
dangerous", and the answer should come from FindPhish running on the
person's own machine. That means a local service, and a local service that
a web page in the browser can reach is a security problem in itself.

## What it would do

- The user right clicks a link, or clicks the toolbar button, and gets the
  FindPhish verdict for that link.
- A link that FindPhish calls phishing shows an interstitial, and the
  user has to choose to go on anyway.
- A link that FindPhish calls suspicious shows a smaller warning, with no
  interstitial.
- Nothing is sent anywhere. The extension talks to the local service, and
  the local service does the same work the command line does.

## Why the obvious version is wrong

The tempting design is a small local web server on port 8080 that accepts
a URL and answers with a verdict. It is about a hundred lines, and it is
dangerous:

- Any web page the user visits can make a request to `localhost:8080`
  unless the service checks where the request came from. A page can use it
  to ask about any link, and it can use it to scan a list of links.
- The service can be asked to look up a domain name, which tells the
  service's author something about what the user is reading.
- If the service follows shortened links, it becomes a proxy that the
  browser can be pointed at, and then it can be used to reach things that
  are on the user's own network.
- A service on a fixed port on every machine is a service that other
  software will eventually find and try to talk to.

None of that is acceptable for a security tool, so the design has to be
different.

## The design that would work

### The service

A local service, bound to `127.0.0.1` only, never to `0.0.0.0` and never
to the machine's real address. It is started by the extension itself, not
left running.

**A random port.** The extension starts the service on a port it picks,
and the port is passed to the extension through the native messaging host,
not through a fixed well known port. Another program on the machine cannot
guess it.

**A secret that changes every time.** When the service starts it writes a
random token into a file that only the user can read, with permissions
that only the user can read. Every request has to carry it. The token is
checked with a constant time comparison, and the service refuses every
request that does not have it.

**A check on where the request came from.** The service only accepts
requests that carry the token. It does not look at the `Origin` header,
because a header can be missing and is not a secret. The token is the
secret, and it is the only thing that is checked.

**A strict request shape.** The only thing the service accepts is a JSON
body with one field, a link, and a maximum length of 2,048 characters. It
rejects anything else without parsing it further.

**No file access.** The service never reads a file that the request names.
The only file it reads is its own cache, and only the paths it wrote
itself.

**No fetching.** The service never fetches a link. It uses the same code
as the command line, which already does not fetch anything except following
a known shortener. If the shortener following is turned off in the
service, the extension has nothing to abuse.

**No configuration and no secrets.** The service does not read the
FindPhish configuration file, and it does not expose any part of it. It
holds no state between requests other than the cache of domain ages and
passive DNS answers, which is the same cache the command line uses.

**A rate limit.** No more than a small number of checks a second, and no
more than a few hundred a minute. A page that tries to use the service to
scan a list of links gets nowhere.

### The extension

**Minimum permissions.** The extension needs `activeTab` and `scripting`
to read the link the user is pointing at, and `nativeMessaging` to talk to
the service. It does not need `webRequest`, it does not need
`tabs`, and it does not need any host permission for the whole web.

**No browsing history.** The extension does not record what the user
reads. It does not report anything anywhere. There is no analytics and no
telemetry, in line with the rest of the project.

**No page content.** The extension reads the link, and nothing else. It
does not read the text of the page, it does not read the forms, and it does
not inject anything into the page.

**A local interstitial.** For a link the tool calls phishing, the
extension opens a local page that shows the verdict, the reasons, and the
evidence, with one button to go on anyway. That page is part of the
extension, not a page fetched from the internet, so it cannot be changed
by someone else.

**The user chooses.** The interstitial is a warning, not a wall. FindPhish
is not certain about these things and it says so, so the extension must
not pretend otherwise.

### Where the answer comes from

The service runs the same `Scanner` the command line runs, with the same
settings, so the answer is the same. The extension shows the same wording:
the model score, the live list state, the domain age, and the final
verdict, all as separate things, because they are separate things.

## What would have to be built

| Piece | Language | Notes |
| --- | --- | --- |
| The local service | Python, using the existing package | A new entry point in `findphish/services/` and a small HTTP server |
| The native messaging host | Rust or Go, or Python with a native library | The part that starts the service and holds the token |
| The extension | TypeScript, using `webextension-polyfill` | Firefox and Chromium from one codebase |
| The interstitial | Plain HTML and CSS in the extension | No remote content, ever |
| The packaging | The extension ships the service inside it | The service has to be found on the machine, which is the hard part |

## The hard part

The service has to exist on the machine. On Linux and macOS that means
either a package the user installs or a copy the extension carries. If the
extension carries it, the extension is large and it has to know where the
Python interpreter is, which is not something a browser extension can find
out on its own.

The honest answer is that this is a product, not a weekend project, and it
should be built on its own branch with its own release cycle rather than
folded into the FindPhish package.

## What would have to be true before shipping it

- The local service passes a review of its own. It is a network service
  on a security tool, and it has to be as careful as the tool.
- There is a test that a web page cannot use the service to scan links.
- There is a test that the service does not follow a link it was not told
  to follow.
- There is a test that the service does not reach anything on the local
  network.
- The user can see what the service is doing and turn it off.

## Why this is not in the code yet

The instructions for this project are clear that an insecure local service
is worse than no extension at all. Getting the service right is a piece of
work in its own right, and doing it badly would put a listening service on
every machine that has FindPhish installed. So the design is written down,
the shape of it is settled, and the code waits for its own branch.
