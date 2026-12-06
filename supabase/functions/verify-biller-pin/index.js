
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const SUPABASE_URL = Deno.env.get("SUPABASE_URL");
const SUPABASE_SERVICE_ROLE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
const BILLER_JWT_SECRET = Deno.env.get("BILLER_JWT_SECRET");

const ALLOWED_ORIGINS = (
  Deno.env.get("BILLER_ALLOWED_ORIGINS") || "http://localhost:5173"
)
  .split(",")
  .map((origin) => origin.trim())
  .filter(Boolean);

const MAX_ATTEMPTS = 5;
const TOKEN_LIFETIME_SECONDS = 15 * 60;

const supabase = createClient(
  SUPABASE_URL,
  SUPABASE_SERVICE_ROLE_KEY,
  {
    auth: {
      autoRefreshToken: false,
      persistSession: false,
    },
  }
);

const encoder = new TextEncoder();

function jsonResponse(data, status, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      ...headers,
    },
  });
}

function base64UrlToBytes(value) {
  const normalized = value
    .replace(/-/g, "+")
    .replace(/_/g, "/");

  const padded = normalized + "=".repeat(
    (4 - (normalized.length % 4)) % 4
  );

  const binary = atob(padded);

  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

function bytesToBase64Url(bytes) {
  let binary = "";

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=/g, "");
}

function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;

  let result = 0;

  for (let i = 0; i < a.length; i++) {
    result |= a[i] ^ b[i];
  }

  return result === 0;
}

async function verifyPin(pin, storedHash) {
  try {
    const parts = storedHash.split("$");

    if (parts.length !== 4 || parts[0] !== "pbkdf2") {
      return false;
    }

    const iterations = Number(parts[1]);

    if (
      !Number.isInteger(iterations) ||
      iterations < 100000 ||
      iterations > 2000000
    ) {
      return false;
    }

    const salt = base64UrlToBytes(parts[2]);
    const expectedHash = base64UrlToBytes(parts[3]);

    if (salt.length !== 16 || expectedHash.length !== 32) {
      return false;
    }

    const keyMaterial = await crypto.subtle.importKey(
      "raw",
      encoder.encode(pin),
      "PBKDF2",
      false,
      ["deriveBits"]
    );

    const derivedBits = await crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        salt,
        iterations,
        hash: "SHA-256",
      },
      keyMaterial,
      256
    );

    const actualHash = new Uint8Array(derivedBits);

    return constantTimeEqual(actualHash, expectedHash);
  } catch {
    return false;
  }
}

async function createBillerToken() {
  const now = Math.floor(Date.now() / 1000);

  const header = {
    alg: "HS256",
    typ: "JWT",
  };

  const payload = {
    iss: "nidhi-borewell",
    aud: "nidhi-borewell-biller",
    sub: "biller",
    role: "biller",
    iat: now,
    exp: now + TOKEN_LIFETIME_SECONDS,
    jti: crypto.randomUUID(),
  };

  const encodedHeader = bytesToBase64Url(
    encoder.encode(JSON.stringify(header))
  );

  const encodedPayload = bytesToBase64Url(
    encoder.encode(JSON.stringify(payload))
  );

  const unsignedToken = `${encodedHeader}.${encodedPayload}`;

  const signingKey = await crypto.subtle.importKey(
    "raw",
    encoder.encode(BILLER_JWT_SECRET),
    {
      name: "HMAC",
      hash: "SHA-256",
    },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "HMAC",
    signingKey,
    encoder.encode(unsignedToken)
  );

  return `${unsignedToken}.${bytesToBase64Url(
    new Uint8Array(signature)
  )}`;
}

Deno.serve(async (req) => {
  const origin = req.headers.get("origin");

  const corsHeaders = {
    "Vary": "Origin",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "authorization, apikey, content-type",
    "Access-Control-Max-Age": "86400",
  };

  if (origin && !ALLOWED_ORIGINS.includes(origin)) {
    return jsonResponse(
      { error: "Origin not allowed" },
      403
    );
  }

  if (origin) {
    corsHeaders["Access-Control-Allow-Origin"] = origin;
  }

  if (req.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: corsHeaders,
    });
  }

  if (req.method !== "POST") {
    return jsonResponse(
      { error: "Method not allowed" },
      405,
      corsHeaders
    );
  }

  if (
    !SUPABASE_URL ||
    !SUPABASE_SERVICE_ROLE_KEY ||
    !BILLER_JWT_SECRET ||
    BILLER_JWT_SECRET.length < 32
  ) {
    return jsonResponse(
      { error: "Server configuration error" },
      500,
      corsHeaders
    );
  }

  try {
    const body = await req.json();
    const pin = body?.pin;

    if (
      typeof pin !== "string" ||
      !/^\d{4,12}$/.test(pin)
    ) {
      return jsonResponse(
        { error: "Enter a valid PIN" },
        400,
        corsHeaders
      );
    }

    // Check whether biller access is enabled.
    const { data: settings, error: settingsError } =
      await supabase
        .from("app_settings")
        .select("allow_biller_access")
        .eq("id", true)
        .single();

    if (settingsError || !settings) {
      console.error("App settings lookup failed");

      return jsonResponse(
        { error: "Unable to verify access settings" },
        500,
        corsHeaders
      );
    }

    if (settings.allow_biller_access !== true) {
      return jsonResponse(
        { error: "Biller access is disabled" },
        403,
        corsHeaders
      );
    }

    // Fetch existing PIN security configuration.
    const { data: security, error: securityError } =
      await supabase
        .from("biller_security")
        .select("pin_hash, failed_attempts, locked_until")
        .eq("id", true)
        .single();

    if (securityError || !security) {
      console.error("Biller security lookup failed");

      return jsonResponse(
        { error: "Unable to verify PIN configuration" },
        500,
        corsHeaders
      );
    }

    // Check active lockout before verifying PIN.
    if (
      security.locked_until &&
      new Date(security.locked_until).getTime() > Date.now()
    ) {
      return jsonResponse(
        {
          error: "Too many failed attempts. Try again later.",
          locked_until: security.locked_until,
        },
        423,
        corsHeaders
      );
    }

    // Verify the entered PIN against the existing hash.
    const isValid = await verifyPin(pin, security.pin_hash);

    if (!isValid) {
      const { data: failure, error: failureError } =
        await supabase.rpc("record_biller_pin_failure");

      if (failureError || !failure) {
        console.error("Failed to record PIN failure");

        return jsonResponse(
          { error: "Unable to process PIN verification" },
          500,
          corsHeaders
        );
      }

      if (failure.locked_until) {
        return jsonResponse(
          {
            error: "Too many failed attempts. Access temporarily locked.",
            failed_attempts: failure.failed_attempts,
            locked_until: failure.locked_until,
          },
          423,
          corsHeaders
        );
      }

      return jsonResponse(
        {
          error: "Incorrect PIN",
          failed_attempts: failure.failed_attempts,
          attempts_remaining: Math.max(
            0,
            MAX_ATTEMPTS - failure.failed_attempts
          ),
        },
        401,
        corsHeaders
      );
    }

    // Reset failed attempts after successful PIN verification.
    const { data: resetSuccess, error: resetError } =
      await supabase.rpc("reset_biller_pin_failures");

    if (resetError || resetSuccess !== true) {
      return jsonResponse(
        { error: "Unable to complete PIN verification" },
        423,
        corsHeaders
      );
    }

    // Generate the custom biller JWT.
    const token = await createBillerToken();

    return jsonResponse(
      {
        success: true,
        message: "Biller authentication successful",
        token,
        token_type: "Bearer",
        expires_in: TOKEN_LIFETIME_SECONDS,
      },
      200,
      corsHeaders
    );

  } catch (error) {
    console.error("PIN verification error:", error.message);

    return jsonResponse(
      { error: "Internal server error" },
      500,
      corsHeaders
    );
  }
});
