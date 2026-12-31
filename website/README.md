# PQSee web page

Static page in the style of https://saariproject.web.illinois.edu/. No build step.

Preview from the repository root:

    python3 -m http.server 8792 --bind 127.0.0.1 --directory website

Then open http://127.0.0.1:8792/

Before publishing:

- The cover, `assets/pqsee-cover.svg`, is an original drawing made by `tools/make-cover.py`. It replaced an image of unknown source, now in `output/cover/`. Do not publish `tools/`.
- Numbers describe release 1.1.0: 1,299 PQC identifiers, and `pqsee analyze --extended data/pqc-pcaps/real/real-handshakes.pcap`. Update them, and the install commands in `index.html` and `assets/pqsee.js`, with each release.
- Publish with `website/tools/publish.sh`. It uploads only this folder to https://postquantum.web.illinois.edu/ and adds version tags, because that server caches files for months.
- The quotes from Iyer, Núñez-Corrales and Sowa come from a draft release dated December 4, 2026. The article NCSA published on December 15 does not include them, so get each person's approval.
- Talk photos: Meg Severson, NCSA. The Iyer and Núñez-Corrales portraits come from the private press folder, and the Sowa portrait from their LinkedIn profile; confirm permission.
- The cover animation is simulated. `MIX` in `assets/pqsee.js` sets the chance that a connection is post-quantum, and the two percentages count the last `WINDOW` connections that reached the center of the sphere.
- The sphere position in the cover image is recorded in `IMG` in `assets/pqsee.js`. Change it with `tools/make-cover.py`.
- The sovereign tables come from `python3 website/tools/make-sovereign.py v1.1.0`. Run it again with each release, and check the 167 in the text. Before the tag exists, use `v1.1.0=next`.
- Text follows the cao-writing-style skill. Keep the three quotes word for word.
- Do not name anything `qc…`: ad blockers hide it, because the Quantcast cookie banner uses that prefix.
- `tls-groups.php` and `certificate-signatures.php` have the TLS groups and the certificate signatures of the catalog, for `connection.php`. Run `python3 website/tools/make-groups.py` for each release.
- The connection note reads `connection.php`, adapted from `tls-check.php` of the PQC dashboard. On 2026-12-24 the web server ran OpenSSL 1.1.1k, which has no post-quantum key exchange, so all visitors see "classical". The note changes by itself if the server gets OpenSSL 3.5 and reports the group. The local preview shows "could not be checked".
- The cover animation always starts by itself, at half speed when the visitor asks for reduced motion (on Windows, "Animation effects" off).
- The world map in "Sovereign algorithms" comes from `tools/make-map.py`; run it after `tools/make-sovereign.py` for a new release. The outlines are the public-domain Natural Earth 1:110m countries.
- `assets/pipeline.svg` is built from `tools/pipeline.tex`, a copy of the repository's `architecture.tex` with the 1.1.0 counts: 1,299 identifiers in 45 post-quantum families. Build it with `pdflatex`, then `pdftocairo -svg`.
- The handshake comparison (`#live-sim`) is hidden. Remove `hidden` in `index.html` to show it again.
- The site runs in its own cPanel account, `postquantum`. cPanel issues the Let's Encrypt certificate and renews it 30 days before it expires. The certificate covers the bare name and `www`.
- `assets/illinois-block-i-primary.svg` is the official full-color Block I, converted from `Illinois_logo_fullcolor_rgb.pdf` in the university's Box folder. Follow https://brand.illinois.edu/visual-identity/logo: at least 30 pixels wide, clear space around it, no changes to its color or shape.
- `is-pqc/index.html` (https://postquantum.web.illinois.edu/is-pqc) is built by `tools/make-is-pqc.py`. It takes the cover, connection note and shared sections from `index.html`; its own text is in the script. `tools/publish.sh` rebuilds it. Run the script by hand to update the local preview.
- `demo/` (https://postquantum.web.illinois.edu/demo/) runs PQSee in a Linux virtual machine in the browser, on [unkernel](https://github.com/pithings/unkernel). `tools/make-demo.py` builds the page and `tools/demo/build.py` builds `demo/vm`, about 20 MB that is not in git. For a new release, change `PQSEE` and its checksum in `build.py` and the versions in the page text, run `build.py`, then test the page in a browser. The machine has no network. `demo/vm/LICENSES.txt` lists the licenses; unkernel, Linux and BusyBox are under the GPL.
