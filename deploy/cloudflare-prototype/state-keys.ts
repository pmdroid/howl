import { decodeHex, digest, encodeHex, requireValue } from "./http.ts";
import { joinBytes, word } from "./native-auth.ts";

const encoder = new TextEncoder();

function stateKeyId(material: string) {
  return digest("howl/d1/state-key-id/v1:" + material);
}

function aesKey(material: string) {
  requireValue(word.test(material) && !/^0+$/.test(material), 503);
  return crypto.subtle.importKey("raw", decodeHex(material), "AES-GCM", false, [
    "encrypt",
    "decrypt",
  ]);
}

export async function sealWithKey(
  material: string,
  context: string,
  bytes: Uint8Array<ArrayBuffer>,
) {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const cipher = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce, additionalData: encoder.encode(context) },
    await aesKey(material),
    bytes,
  );
  return encodeHex(joinBytes(nonce, new Uint8Array(cipher)));
}

async function openWithKey(material: string, context: string, text: string) {
  const key = await aesKey(material);
  const bytes = decodeHex(text);
  try {
    return new Uint8Array(
      await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: bytes.slice(0, 12), additionalData: encoder.encode(context) },
        key,
        bytes.slice(12),
      ),
    );
  } catch {
    return null;
  }
}

export async function unsealWithKey(material: string, context: string, text: string) {
  const bytes = await openWithKey(material, context, text);
  requireValue(bytes, 403);
  return bytes;
}

export async function seal(env: Env, context: string, bytes: Uint8Array<ArrayBuffer>) {
  const key = env.CONTROL_STATE_KEY;
  return "v1." + (await stateKeyId(key)) + "." + (await sealWithKey(key, context, bytes));
}

export async function unseal(env: Env, context: string, text: string) {
  const versioned = /^v1\.([0-9a-f]{64})\.([0-9a-f]+)$/.exec(text);
  requireValue(versioned || /^[0-9a-f]+$/.test(text), 503);
  const current = env.CONTROL_STATE_KEY;
  for (const key of [current, env.CONTROL_STATE_PREVIOUS_KEY]) {
    if (!key || (versioned && versioned[1] !== (await stateKeyId(key)))) continue;
    const bytes = await openWithKey(key, context, versioned?.[2] ?? text);
    if (bytes) return { bytes, current: Boolean(versioned && key === current) };
  }
  requireValue(false, 503);
}
