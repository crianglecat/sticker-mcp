import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import path from "node:path";
import fs from "node:fs/promises";
import * as http from "node:http";
import * as https from "node:https";
import { lookup as dnsLookup } from "node:dns/promises";
import { isIP } from "node:net";
import sharp from "sharp";
import type { AppConfig } from "./config.js";
import { imageOrigins } from "./config.js";
import type { Sticker, StickerStorage } from "./storage.js";
import { createStickerUploadSlot } from "./upload-slots.js";
import { STICKER_VIEW_MIME, STICKER_VIEW_URI, stickerViewHtml } from "./widget/sticker-view-html.js";

const MAX_DOWNLOAD_BYTES = 8 * 1024 * 1024;
const ALLOWED_MIME = ["image/png", "image/jpeg", "image/gif", "image/webp", "image/avif"];
const stickerPayloadSchema = {
  id: z.string(),
  name: z.string(),
  emotions: z.array(z.string()),
  imageUrl: z.string(),
  mimeType: z.string(),
  matchedQuery: z.string()
};
const stickerUploadSchema = {
  uploadUrl: z.string(),
  method: z.literal("PUT"),
  expiresAt: z.string(),
  maxBytes: z.number(),
  name: z.string(),
  emotions: z.array(z.string())
};

function cspMeta(config: AppConfig) {
  const origins = imageOrigins(config);
  const meta: Record<string, unknown> = {
    ui: { csp: { resourceDomains: origins, connectDomains: origins } },
    "openai/widgetCSP": { resource_domains: origins, connect_domains: origins }
  };
  if (config.publicBaseUrl) {
    meta["openai/widgetDomain"] = new URL(config.publicBaseUrl).origin;
  }
  return meta;
}

export interface StickerPayload {
  id: string;
  name: string;
  emotions: string[];
  /** Public HTTPS URL when PUBLIC_BASE_URL is set, otherwise a base64 data URI. */
  imageUrl: string;
  mimeType: string;
  matchedQuery: string;
}

async function toPayload(
  config: AppConfig,
  storage: StickerStorage,
  sticker: Sticker,
  matchedQuery: string
): Promise<StickerPayload> {
  let imageUrl: string;
  let mimeType = sticker.mimeType;
  if (config.publicBaseUrl) {
    imageUrl = `${config.publicBaseUrl}/images/${storage.publicFilename(sticker)}`;
  } else {
    const inline = await storage.readForInline(sticker);
    mimeType = inline.mimeType;
    imageUrl = `data:${mimeType};base64,${inline.buffer.toString("base64")}`;
  }
  return { id: sticker.id, name: sticker.name, emotions: sticker.emotions, imageUrl, mimeType, matchedQuery };
}

async function catalogText(storage: StickerStorage): Promise<string> {
  const stickers = await storage.getAllStickers();
  if (stickers.length === 0) {
    return "Sticker library is empty. Add stickers with add_sticker when you already have an image URL, or create_sticker_upload when you need to upload attached image bytes directly to this sticker library.";
  }
  const catalog = stickers.map((s) => ({ id: s.id, name: s.name, tags: s.emotions }));
  return JSON.stringify(catalog, null, 2);
}

async function detectMime(buffer: Buffer, fallback: string): Promise<string> {
  try {
    const meta = await sharp(buffer).metadata();
    const map: Record<string, string> = {
      png: "image/png",
      jpeg: "image/jpeg",
      jpg: "image/jpeg",
      gif: "image/gif",
      webp: "image/webp",
      avif: "image/avif"
    };
    const detected = meta.format ? map[meta.format] : undefined;
    if (detected) return detected;
  } catch {
    // fall through to header-based fallback
  }
  return fallback;
}

interface ResolvedAddress {
  address: string;
  family: 4 | 6;
}

interface DownloadResult {
  status: number;
  location?: string;
  contentType: string;
  buffer: Buffer;
}

function parseIpv4(value: string): number[] | null {
  const parts = value.split(".");
  if (parts.length !== 4) return null;
  const octets = parts.map((part) => Number(part));
  return octets.every((part) => Number.isInteger(part) && part >= 0 && part <= 255) ? octets : null;
}

function expandIpv6(value: string): number[] | null {
  let input = value.toLowerCase().split("%")[0] ?? "";
  if (input.includes(".")) {
    const lastColon = input.lastIndexOf(":");
    const ipv4 = parseIpv4(input.slice(lastColon + 1));
    if (!ipv4) return null;
    const high = ((ipv4[0] ?? 0) << 8) | (ipv4[1] ?? 0);
    const low = ((ipv4[2] ?? 0) << 8) | (ipv4[3] ?? 0);
    input = `${input.slice(0, lastColon)}:${high.toString(16)}:${low.toString(16)}`;
  }

  const halves = input.split("::");
  if (halves.length > 2) return null;
  const left = (halves[0] ?? "").split(":").filter(Boolean);
  const right = (halves[1] ?? "").split(":").filter(Boolean);
  const zeroCount = halves.length === 2 ? 8 - left.length - right.length : 0;
  if (zeroCount < 0 || (halves.length === 1 && left.length !== 8)) return null;
  const parts = [...left, ...Array(zeroCount).fill("0"), ...right];
  if (parts.length !== 8) return null;
  const numbers = parts.map((part) => Number.parseInt(part, 16));
  return numbers.every((part) => Number.isInteger(part) && part >= 0 && part <= 0xffff) ? numbers : null;
}

function isPublicIpv4(value: string): boolean {
  const parts = parseIpv4(value);
  if (!parts) return false;
  const [a = 0, b = 0, c = 0] = parts;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && (b === 0 || b === 168 || (b === 88 && c === 99))) return false;
  if (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) return false;
  if (a === 203 && b === 0 && c === 113) return false;
  return true;
}

function isPublicIpv6(value: string): boolean {
  const parts = expandIpv6(value);
  if (!parts) return false;
  const [first = 0, second = 0] = parts;
  if (parts.every((part) => part === 0)) return false;
  if (parts.slice(0, 7).every((part) => part === 0) && parts[7] === 1) return false;
  if ((first & 0xfe00) === 0xfc00) return false;
  if ((first & 0xffc0) === 0xfe80) return false;
  if ((first & 0xff00) === 0xff00) return false;
  if (first === 0x2001 && (second === 0x0db8 || second === 0x0002)) return false;

  const ipv4Mapped = parts.slice(0, 5).every((part) => part === 0) && parts[5] === 0xffff;
  if (ipv4Mapped) {
    const high = parts[6] ?? 0;
    const low = parts[7] ?? 0;
    return isPublicIpv4(`${high >> 8}.${high & 255}.${low >> 8}.${low & 255}`);
  }
  return true;
}

function isPublicAddress(address: string): boolean {
  const family = isIP(address);
  if (family === 4) return isPublicIpv4(address);
  if (family === 6) return isPublicIpv6(address);
  return false;
}

async function resolvePublicAddress(hostname: string): Promise<ResolvedAddress> {
  const host = hostname.replace(/^\[|\]$/g, "");
  const literalFamily = isIP(host);
  const addresses = literalFamily
    ? [{ address: host, family: literalFamily }]
    : await dnsLookup(host, { all: true, verbatim: true });

  if (addresses.length === 0 || addresses.some((entry) => !isPublicAddress(entry.address))) {
    throw new Error("Image URL must resolve only to public internet addresses.");
  }
  const selected = addresses[0];
  if (!selected || (selected.family !== 4 && selected.family !== 6)) {
    throw new Error("Could not resolve a public image host.");
  }
  return { address: selected.address, family: selected.family };
}

async function requestPublicUrl(url: URL): Promise<DownloadResult> {
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new Error("Only public http(s) image URLs are supported.");
  }
  if (url.username || url.password) {
    throw new Error("Image URLs containing credentials are not supported.");
  }

  const resolved = await resolvePublicAddress(url.hostname);
  const transport = url.protocol === "https:" ? https : http;
  const pinnedLookup = ((
    _hostname: string,
    _options: unknown,
    callback: (error: NodeJS.ErrnoException | null, address: string, family: number) => void
  ) => callback(null, resolved.address, resolved.family)) as NonNullable<http.RequestOptions["lookup"]>;

  return new Promise<DownloadResult>((resolve, reject) => {
    const request = transport.request(
      {
        protocol: url.protocol,
        hostname: url.hostname,
        port: url.port || undefined,
        path: `${url.pathname}${url.search}`,
        method: "GET",
        headers: {
          Accept: ALLOWED_MIME.join(", "),
          "User-Agent": "sticker-mcp/1.1"
        },
        lookup: pinnedLookup,
        servername: url.protocol === "https:" ? url.hostname : undefined
      },
      (response) => {
        const status = response.statusCode ?? 0;
        const location = response.headers.location;
        if (status >= 300 && status < 400 && location) {
          response.resume();
          resolve({ status, location, contentType: "", buffer: Buffer.alloc(0) });
          return;
        }
        if (status < 200 || status >= 300) {
          response.resume();
          reject(new Error(`Download failed: HTTP ${status}`));
          return;
        }

        const declaredLength = Number(response.headers["content-length"] ?? 0);
        if (Number.isFinite(declaredLength) && declaredLength > MAX_DOWNLOAD_BYTES) {
          response.destroy();
          reject(new Error("Image exceeds the 8MB limit."));
          return;
        }

        const chunks: Buffer[] = [];
        let total = 0;
        response.on("data", (chunk: Buffer) => {
          total += chunk.length;
          if (total > MAX_DOWNLOAD_BYTES) {
            response.destroy(new Error("Image exceeds the 8MB limit."));
            return;
          }
          chunks.push(chunk);
        });
        response.on("end", () => {
          resolve({
            status,
            contentType: String(response.headers["content-type"] ?? "image/png").split(";")[0]?.trim() || "image/png",
            buffer: Buffer.concat(chunks, total)
          });
        });
        response.on("error", reject);
      }
    );

    request.setTimeout(20_000, () => request.destroy(new Error("Image download timed out.")));
    request.on("error", reject);
    request.end();
  });
}

async function downloadPublicImage(imageUrl: string): Promise<{ buffer: Buffer; mimeType: string }> {
  let current = new URL(imageUrl);
  const visited = new Set<string>();

  for (let redirects = 0; redirects <= 5; redirects += 1) {
    if (visited.has(current.href)) throw new Error("Image URL redirect loop detected.");
    visited.add(current.href);

    const result = await requestPublicUrl(current);
    if (result.location) {
      if (redirects === 5) throw new Error("Image URL has too many redirects.");
      current = new URL(result.location, current);
      continue;
    }
    return { buffer: result.buffer, mimeType: result.contentType };
  }
  throw new Error("Image download failed.");
}

async function readImageUrl(imageUrl: string): Promise<{ buffer: Buffer; mimeType: string }> {
  if (imageUrl.startsWith("data:image/")) {
    throw new Error("add_sticker does not accept data URI or base64 image data. Use create_sticker_upload and upload the original image bytes to the returned uploadUrl.");
  }

  const downloaded = await downloadPublicImage(imageUrl);
  const mimeType = await detectMime(downloaded.buffer, downloaded.mimeType);
  if (!ALLOWED_MIME.includes(mimeType)) {
    throw new Error(`Unsupported image type '${mimeType}'. Allowed: ${ALLOWED_MIME.join(", ")}`);
  }
  return { buffer: downloaded.buffer, mimeType };
}

function describeImageUrl(imageUrl: string): string {
  if (imageUrl.startsWith("data:image/")) {
    const match = /^data:(image\/[\w.+-]+);base64,(.+)$/s.exec(imageUrl);
    const byteLength = match?.[2] ? Buffer.byteLength(match[2], "base64") : 0;
    return `rejected data-uri ${match?.[1] ?? "unknown"} ${byteLength} bytes`;
  }
  try {
    const url = new URL(imageUrl);
    return `${url.protocol}//${url.host}${url.pathname}`;
  } catch {
    return "invalid image URL";
  }
}

async function addStickerFromImageUrl(storage: StickerStorage, name: string, emotions: string[], imageUrl: string) {
  const { buffer, mimeType } = await readImageUrl(imageUrl);
  return storage.addSticker(name, emotions, buffer, mimeType);
}

function uploadUrl(config: AppConfig, token: string) {
  const base = config.publicBaseUrl ?? `http://127.0.0.1:${config.port}`;
  return `${base}/api/stickers/upload/${token}`;
}

export interface CreateServerOptions {
  /** Tools that read the server's local filesystem are only safe on local stdio transport. */
  allowLocalFileAccess?: boolean;
}

export function createStickerServer(
  config: AppConfig,
  storage: StickerStorage,
  options: CreateServerOptions = {}
): McpServer {
  const server = new McpServer({ name: "sticker-mcp", version: "1.1.0" });
  const csp = cspMeta(config);
  const widgetMeta = {
    ui: { resourceUri: STICKER_VIEW_URI },
    "openai/outputTemplate": STICKER_VIEW_URI
  };

  server.registerResource(
    "sticker-view",
    STICKER_VIEW_URI,
    {
      title: "Sticker View",
      description: "Inline sticker rendering for chat.",
      mimeType: STICKER_VIEW_MIME,
      _meta: csp
    },
    async () => ({
      contents: [
        { uri: STICKER_VIEW_URI, mimeType: STICKER_VIEW_MIME, text: stickerViewHtml(), _meta: csp }
      ]
    })
  );

  server.registerTool(
    "send_sticker",
    {
      title: "Send Sticker",
      description:
        "Send an expressive sticker (meme/表情包) that renders as an image in the chat. " +
        "Use this proactively whenever a sticker would make the reply more fun or expressive — " +
        "reacting to good/bad news, greeting, teasing, celebrating, comforting. " +
        "Pick `query` based on the conversation's mood (an emotion or scene word such as 开心 / 委屈 / 干杯 / good night). " +
        "If you have not seen the library yet in this conversation, call list_available_stickers first and choose a tag from it. " +
        "If several stickers match, a random one is chosen — you can pass stickerId to force an exact sticker.",
      inputSchema: {
        query: z
          .string()
          .min(1)
          .max(60)
          .describe("Emotion/scene tag or sticker name to match, e.g. '开心', 'sad', '猫猫疑惑'."),
        stickerId: z.string().optional().describe("Exact sticker id from list_available_stickers; overrides query matching.")
      },
      outputSchema: stickerPayloadSchema,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: false
      },
      _meta: widgetMeta
    },
    async ({ query, stickerId }) => {
      let sticker: Sticker | null = null;
      if (stickerId) {
        sticker = await storage.getById(stickerId);
        if (!sticker) {
          return {
            content: [{ type: "text", text: `No sticker with id '${stickerId}'. Current library:\n${await catalogText(storage)}` }],
            isError: true
          };
        }
      } else {
        const { picked } = await storage.findByQuery(query);
        sticker = picked;
        if (!sticker) {
          return {
            content: [
              {
                type: "text",
                text:
                  `No sticker matched '${query}'. Pick a tag from the current library and retry:\n` +
                  (await catalogText(storage))
              }
            ],
            isError: true
          };
        }
      }

      const payload = await toPayload(config, storage, sticker, query);
      return {
        content: [
          {
            type: "text",
            text: `Sent sticker '${sticker.name}' (tags: ${sticker.emotions.join(", ")}). It is now visible in the chat — no need to describe or re-send it.`
          },
          { type: "text", text: JSON.stringify(payload) }
        ],
        structuredContent: payload as unknown as Record<string, unknown>,
        _meta: widgetMeta
      };
    }
  );

  server.registerTool(
    "list_available_stickers",
    {
      title: "List Available Stickers",
      description:
        "List every sticker in the library with its id, name and emotion/scene tags. " +
        "Call this once early in a conversation (or when send_sticker reports no match) so you know which moods you can express; " +
        "afterwards you can call send_sticker directly.",
      annotations: { readOnlyHint: true, openWorldHint: false }
    },
    async () => ({
      content: [{ type: "text", text: await catalogText(storage) }]
    })
  );

  server.registerTool(
    "add_sticker",
    {
      title: "Add Sticker",
      description:
        "Add an image to the sticker library from an existing public http(s) image URL only. Do not pass data:image URIs or base64 here. " +
        "If you have the user's attached image bytes/file, call create_sticker_upload instead and upload the original bytes directly to this sticker library. Do not use third-party image hosts. " +
        "If the user already described what the image is, do not spend tokens visually analyzing it; use the user's description to choose the name and tags. If the user did not describe it, inspect the image enough to choose a short name plus 1-8 emotion/scene tags. Supported formats: png / jpeg / gif / webp / avif, max 8MB.",
      inputSchema: {
        name: z.string().min(1).max(60).describe("Short display name, e.g. 'Claude酱点赞'."),
        emotions: z
          .array(z.string().min(1).max(30))
          .min(1)
          .max(8)
          .describe("Emotion/scene tags describing when to send it, e.g. ['点赞', '开心', '赞', 'thumbs up']."),
        imageUrl: z
          .string()
          .url()
          .refine((value) => value.startsWith("https://") || value.startsWith("http://"), "Must be an http(s) URL, not a data URI.")
          .describe("Public http(s) image URL only. Do not pass data:image or base64.")
      },
      outputSchema: stickerUploadSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: true
      }
    },
    async ({ name, emotions, imageUrl }) => {
      console.log(`[add_sticker] requested name="${name}" tags=${JSON.stringify(emotions)} imageUrl=${describeImageUrl(imageUrl)}`);
      try {
        const sticker = await addStickerFromImageUrl(storage, name, emotions, imageUrl);
        console.log(`[add_sticker] added id=${sticker.id} name="${sticker.name}" mime=${sticker.mimeType}`);
        return {
          content: [
            {
              type: "text",
              text: `Added sticker '${sticker.name}' (id ${sticker.id}, tags: ${sticker.emotions.join(", ")}). You can send it right away with send_sticker.`
            }
          ]
        };
      } catch (e) {
        console.warn(`[add_sticker] failed name="${name}": ${e instanceof Error ? e.message : String(e)}`);
        return {
          content: [{ type: "text", text: `Failed to add sticker: ${e instanceof Error ? e.message : String(e)}` }],
          isError: true
        };
      }
    }
  );

  server.registerTool(
    "create_sticker_upload",
    {
      title: "Create Sticker Upload URL",
      description:
        "Create a one-time upload URL on this sticker library for the user's attached image bytes/file. Use this when adding a sticker from an attachment. " +
        "After this tool returns, upload the original image bytes directly to uploadUrl with HTTP PUT and Content-Type image/png, image/jpeg, image/gif, image/webp, or image/avif. The sticker is saved as soon as the PUT succeeds; do not call add_sticker afterwards. " +
        "Do not upload the image to third-party image hosts. Do not curl the MCP endpoint. If the user already told you what the image is, skip visual analysis and use that description for the name and tags. If not, inspect the image enough to name and tag it. The URL expires in 10 minutes.",
      inputSchema: {
        name: z.string().min(1).max(60).describe("Short display name, e.g. 'Claude酱点赞'."),
        emotions: z
          .array(z.string().min(1).max(30))
          .min(1)
          .max(8)
          .describe("Emotion/scene tags describing when to send it, e.g. ['点赞', '开心', '赞', 'thumbs up'].")
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: false
      }
    },
    async ({ name, emotions }) => {
      const slot = createStickerUploadSlot(name, emotions);
      const url = uploadUrl(config, slot.token);
      console.log(`[create_sticker_upload] token=${slot.token} name="${slot.name}" tags=${JSON.stringify(slot.emotions)}`);
      return {
        content: [
          {
            type: "text",
            text:
              `Upload the original image bytes directly to this sticker library with HTTP PUT:\n${url}\n` +
              `Use Content-Type image/png, image/jpeg, image/gif, image/webp, or image/avif. Max 8MB. ` +
              `The sticker '${slot.name}' will be saved immediately when the PUT succeeds. Do not use a third-party image host.`
          }
        ],
        structuredContent: {
          uploadUrl: url,
          method: "PUT",
          expiresAt: new Date(slot.expiresAt).toISOString(),
          maxBytes: MAX_DOWNLOAD_BYTES,
          name: slot.name,
          emotions: slot.emotions
        }
      };
    }
  );

  if (options.allowLocalFileAccess) {
    server.registerTool(
      "add_sticker_by_path",
      {
        title: "Add Sticker From Local Path",
        description:
          "Add a new sticker from an image file on this computer (local/stdio mode only). " +
          "Use when the user gives a local file path. Supported: png / jpeg / gif / webp / avif, max 8MB.",
        inputSchema: {
          name: z.string().min(1).max(60).describe("Short display name."),
          emotions: z.array(z.string().min(1).max(30)).min(1).max(8).describe("Emotion/scene tags."),
          filePath: z.string().describe("Absolute path to the image file.")
        },
        annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: false }
      },
      async ({ name, emotions, filePath }) => {
        try {
          const absolutePath = path.resolve(filePath);
          const buffer = await fs.readFile(absolutePath);
          if (buffer.length > MAX_DOWNLOAD_BYTES) throw new Error("Image exceeds the 8MB limit.");
          const ext = path.extname(absolutePath).toLowerCase();
          const fallback =
            ext === ".jpg" || ext === ".jpeg" ? "image/jpeg" :
            ext === ".gif" ? "image/gif" :
            ext === ".webp" ? "image/webp" :
            ext === ".avif" ? "image/avif" : "image/png";
          const mimeType = await detectMime(buffer, fallback);
          if (!ALLOWED_MIME.includes(mimeType)) throw new Error(`Unsupported image type '${mimeType}'.`);
          const sticker = await storage.addSticker(name, emotions, buffer, mimeType);
          return {
            content: [{ type: "text", text: `Added sticker '${sticker.name}' (id ${sticker.id}).` }]
          };
        } catch (e) {
          return {
            content: [{ type: "text", text: `Failed: ${e instanceof Error ? e.message : String(e)}` }],
            isError: true
          };
        }
      }
    );
  }

  return server;
}
