# Read-aloud audio (`oa.tts`)

A published page cannot fetch (the sandbox sets `connect-src 'none'`). To read
text aloud with a natural voice, ask the viewer for the audio. No opt-in, no
API key in the page.

## Page API

`oa.tts` exists before the page's own scripts run.

```js
let current;                                   // one request at a time
async function speak(text) {
  current?.abort();                            // switching cards drops the old request
  current = new AbortController();
  const blob = await oa.tts.fetchAudio(text, { signal: current.signal }); // audio/mpeg Blob
  const audio = new Audio(URL.createObjectURL(blob));
  audio.onended = () => URL.revokeObjectURL(audio.src);
  await audio.play();
}
```

- `text`: 1 to 8000 characters.
- The same text is stored on the server after its first request, so a replay
  is instant.
- An aborted call rejects with an error named `AbortError`.
- Other failures reject with an `Error` that has `.status`: `400` bad text,
  `403` password page, `404` no access, `429` too many new texts in a minute
  (30 per client, 60 for the whole site), `503` this deploy has no TTS, `502`
  the voice service failed or timed out, `0` network error.
- **Not on password pages**: the server only holds their ciphertext, so it
  cannot tell who unlocked the page.

Keep `window.speechSynthesis` as the fallback when the call rejects.
