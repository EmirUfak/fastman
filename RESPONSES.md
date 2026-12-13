# Response previews and downloads

Desktop and CLI sends capture up to **2 MiB** in memory. They continue reading
to find the full size, stopping when a chunk crosses **64 MiB** or the request
times out (100–300,000 ms, clamped from the request setting). A body that ends
exactly at 2 MiB fits. A capture can be truncated even when the full size is
known. If the transfer limit is reached, the observed size is a lower bound
that includes the chunk that crossed the limit.

Sizes count body bytes **after reqwest's automatic gzip, Brotli, or deflate
decoding**, where applicable. They are not wire sizes. Fastman does not derive
wire size from `Content-Length`. Header timing includes redirects and ends when
the final headers arrive. Body-read timing stops at EOF or the transfer limit.
Timeouts and stream errors fail the send.

Previews show up to **48 KiB of UTF-8 text** or **256 bytes as hex**. The content
type and declared charset are metadata; previews check the captured bytes for
UTF-8 regardless of the declaration, without transcoding. Desktop formats
complete JSON that fits the preview budget on a worker, with size and nesting
limits. Search and copy use the same preview shown in the body panel. Known
request credentials are masked before previewing. CLI `--raw` skips display
redaction and terminal escaping but still shows a bounded preview.

Chain JSON assertions and captures require a complete capture and use
serde_json's default nesting limit. Incomplete capture and malformed JSON
produce different failures. Body-size checks use the observed decoded count:
when the full size is unknown, a check can fail conclusively but cannot pass.
In version 1 CLI chain reports, the legacy `bytes_received` field still means
captured bytes; `decoded_bytes_observed` and `transfer_limited` describe the read.

## Save a response to a file

- **Desktop:** Choose **Download…** in the response toolbar and select a new
  file. This sends the current request again, including its method and body.
- **CLI:** Run `fastman-cli send --output <new-file> <project-id> <request-id>`.
  Add `--env <name-or-id>` to select an environment.

A download saves the full body of a successful final HTTP 2xx response, up to
**512 MiB** after automatic content decoding, within the request timeout. It
writes bytes without text conversion, pretty-printing, or redaction. Unsupported
content encodings remain encoded. The file can contain secrets.

Fastman writes a temporary file in the destination directory and publishes it
only after the body and file writes complete. Existing destinations are never
overwritten, even if created during the download. Cancel in Desktop or press
Ctrl-C in CLI before publication to stop the download. Cancellation, HTTP
failure, limits, and I/O errors clean up the temporary file. An abrupt process
kill or system crash can leave a `.fastman-download-*` temporary file. Cancel
does not undo server-side effects or remove a file already published.

Ordinary sends never write response bodies to disk.
