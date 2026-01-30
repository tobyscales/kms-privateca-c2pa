const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const functions = require('@google-cloud/functions-framework');
const { Storage } = require('@google-cloud/storage');
const { SecretManagerServiceClient } = require('@google-cloud/secret-manager');
const { KeyManagementServiceClient } = require('@google-cloud/kms');
const { CertificateAuthorityServiceClient } = require('@google-cloud/security-private-ca');
const {
    Builder,
    CallbackSigner,
    IdentityAssertionBuilder,
    IdentityAssertionSigner,
    CallbackCredentialHolder
} = require('@contentauth/c2pa-node');
const { Encoder, Tag } = require('cbor-x');

const cborEncoder = new Encoder({ mapsAsObjects: false }); // Ensure Maps are encoded as CBOR Maps

// --- clients ---
const storage = new Storage();
const secretManager = new SecretManagerServiceClient();
const kmsClient = new KeyManagementServiceClient();
const caClient = new CertificateAuthorityServiceClient();

const SUPPORTED_MIME_TYPES = {
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".png": "image/png",
    ".webp": "image/webp",
    ".gif": "image/gif",
    ".tiff": "image/tiff",
    ".mp4": "video/mp4",
    ".mov": "video/quicktime",
    ".m4a": "audio/mp4",
    ".mp3": "audio/mpeg"
};

async function getSecret(projectId, secretId, versionId = "latest") {
    const name = `projects/${projectId}/secrets/${secretId}/versions/${versionId}`;
    const [version] = await secretManager.accessSecretVersion({ name });
    return version.payload.data.toString();
}

function derToRawSignature(derBuffer, curveSizeBytes = 32) {
    // ECDSA Signature DER format: 0x30 <len> 0x02 <lenR> <R> 0x02 <lenS> <S>
    let offset = 0;
    if (derBuffer[offset++] !== 0x30) throw new Error("Invalid DER signature: missing Sequence");

    // Length of sequence (skip)
    let seqLen = derBuffer[offset++];
    if (seqLen & 0x80) { // Long form length (rare for ECDSA P256 sigs < 128 bytes)
        const lenBytes = seqLen & 0x7F;
        offset += lenBytes;
    }

    function readInteger() {
        if (derBuffer[offset++] !== 0x02) throw new Error("Invalid DER signature: expected Integer");
        let len = derBuffer[offset++];
        let val = derBuffer.slice(offset, offset + len);
        offset += len;
        // DER integers are signed. If first byte has high bit, it's negative?
        // No, positive integers with high bit set are prefixed with 0x00.
        // We just needed raw bytes, but we might need to trim leading zero if present.
        if (val.length > curveSizeBytes && val[0] === 0x00) {
            val = val.slice(1);
        }
        return val;
    }

    let r = readInteger();
    let s = readInteger();

    // Pad to curve size if needed
    if (r.length < curveSizeBytes) {
        const pad = Buffer.alloc(curveSizeBytes - r.length);
        r = Buffer.concat([pad, r]);
    } else if (r.length > curveSizeBytes) {
        // Should not happen after trimming leading zero, but safety:
        r = r.slice(r.length - curveSizeBytes);
    }

    if (s.length < curveSizeBytes) {
        const pad = Buffer.alloc(curveSizeBytes - s.length);
        s = Buffer.concat([pad, s]);
    } else if (s.length > curveSizeBytes) {
        s = s.slice(s.length - curveSizeBytes);
    }

    return Buffer.concat([r, s]);
}

async function resolveKmsVersion(kmsKeyId) {
    if (kmsKeyId.includes("cryptoKeyVersions")) {
        return kmsKeyId;
    }
    console.log(`🔑 Resolving Primary Version for Key: ${kmsKeyId.split('/').pop()}`);
    const [key] = await kmsClient.getCryptoKey({ name: kmsKeyId });
    if (!key.primary) {
        throw new Error(`KMS Key ${kmsKeyId} has no primary version enabled.`);
    }
    return key.primary.name;
}

async function getKmsPublicKeyDer(kmsVersionId) {
    const [response] = await kmsClient.getPublicKey({ name: kmsVersionId });
    // response.pem is a string containing the PEM.
    // We need DER.
    const pem = response.pem;
    // Simple PEM to DER conversion (crypto module)
    const pubKey = crypto.createPublicKey(pem);
    return pubKey.export({ type: 'spki', format: 'der' });
}

async function getMatchingCertChain(caPoolFullName, kmsVersionId) {
    console.log(`🔍 Fetching Public Key for Version: ${kmsVersionId.split('/').pop()}...`);
    const targetPubKeyDer = await getKmsPublicKeyDer(kmsVersionId);

    console.log(`🔍 Searching CA Pool: ${caPoolFullName}...`);
    // List certificates
    const [certificates] = await caClient.listCertificates({ parent: caPoolFullName });

    const candidates = certificates.filter(c =>
        !c.revocationDetails || c.revocationDetails.revocationState !== 'REVOKED' // approximate check
    );

    for (const cert of candidates) {
        const certPem = cert.pemCertificate;
        const certObj = crypto.createPublicKey(certPem);
        const certPubKeyDer = certObj.export({ type: 'spki', format: 'der' });

        if (targetPubKeyDer.equals(certPubKeyDer)) {
            console.log(`✅ Found MATCHING Certificate: ${cert.name}`);
            const chainParts = [certPem.trim()];
            if (cert.pemCertificateChain) {
                cert.pemCertificateChain.forEach(part => chainParts.push(part.trim()));
            }
            return Buffer.from(chainParts.join('\n'));
        }
    }
    throw new Error(`No active certificate found in pool that matches KMS Key: ${kmsVersionId}`);
}

async function signWithKms(kmsVersionId, data) {
    console.log(`✍️ KMS Signing ${data.length} bytes with ${kmsVersionId.split('/').pop()}...`);
    const hash = crypto.createHash('sha256').update(data).digest();
    const [signResponse] = await kmsClient.asymmetricSign({
        name: kmsVersionId,
        digest: { sha256: hash }
    });
    return derToRawSignature(signResponse.signature);
}

function prepareSignerPayload(payload) {
    // Convert SignerPayload to CAWG CBOR map structure
    const map = new Map();
    // sig_type: text string (1..max-tstr-length)
    map.set('sig_type', payload.sigType);

    // referenced_assertions: array of hashed-uri-map
    // hashed-uri-map = { "url": tstr, "hash": bstr, "alg": tstr }
    const refAssertions = (payload.referencedAssertions || []).map(ra => {
        const raMap = new Map();
        raMap.set('url', ra.url);
        // hash is Uint8Array/Buffer
        raMap.set('hash', Buffer.from(ra.hash));
        // c2pa-node might provide alg/algorithm, standard default usually sha256 if not specified?
        // C2PA `HashedUri` interface typically has url/hash/alg.
        if (ra.alg) raMap.set('alg', ra.alg);
        return raMap;
    });

    // CAWG schema: "referenced_assertions": [1* $hashed-uri-map]
    map.set('referenced_assertions', refAssertions);

    // role: [1* tstr] (optional)
    if (payload.roles && payload.roles.length > 0) {
        map.set('role', payload.roles);
    }

    return map;
}

functions.cloudEvent('c2paSignPubSub', async (cloudEvent) => {
    const data = cloudEvent.data;
    const bucketName = data.bucket;
    const fileName = data.name;

    if (!bucketName || !fileName) return;

    const projectId = process.env.PROJECT_ID;
    const rawKmsId = process.env.KMS_KEY_ID;
    const caPoolId = process.env.CA_POOL_ID;
    const signedBucketName = process.env.SIGNED_BUCKET_NAME;

    if (bucketName === signedBucketName) {
        console.log("Loop protection: Skipping.");
        return;
    }

    const parsedPath = path.parse(fileName);
    const ext = parsedPath.ext.toLowerCase();

    if (!SUPPORTED_MIME_TYPES[ext]) {
        console.log(`⚠️ Skipping unsupported file type: ${fileName}`);
        return;
    }
    const targetMimeType = SUPPORTED_MIME_TYPES[ext];

    const tempInput = `/tmp/${fileName}`;
    const tempOutput = `/tmp/signed-${fileName}`;

    try {
        console.log(`🚀 Processing ${fileName} (${targetMimeType})`);
        const kmsVersionId = await resolveKmsVersion(rawKmsId);
        const claimGenerator = await getSecret(projectId, process.env.CLAIM_GENERATOR_SECRET_ID);

        // 1. Download
        await storage.bucket(bucketName).file(fileName).download({ destination: tempInput });

        // 2. Get Cert Chain
        const certChainBuf = await getMatchingCertChain(caPoolId, kmsVersionId);

        // 3. Define Callback Signer Logic for C2PA Manifest
        const signCallback = async (data) => {
            return signWithKms(kmsVersionId, data);
        };

        // 4. Create Standard Signer for Manifest
        const signer = await (async () => {
            const signerConfig = {
                alg: 'es256',
                certs: [certChainBuf],
                reserveSize: 4096,
                directCoseHandling: false // SDK will handle COSE wrapping
            };
            return CallbackSigner.newSigner(signerConfig, signCallback);
        })();

        // 5. CAWG Identity Assertion Setup
        // Create Credential Holder for Identity Assertion (CAWG)
        // This signs the `signer_payload` structure.
        const credentialHolderCallback = async (signerPayload) => {
            console.log("🆔 Signing CAWG Identity Assertion Payload...");
            // 1. Map payload to proper structure
            const payloadMap = prepareSignerPayload(signerPayload);
            // 2. Encode to CBOR
            const cborBytes = cborEncoder.encode(payloadMap);
            // 3. Sign CBOR bytes using KMS
            const rawSignature = await signWithKms(kmsVersionId, cborBytes);

            // 4. Wrap in COSE_Sign1 (Detached)
            // Structure: [protected, unprotected, payload, signature]
            // Protected Header: { alg: ES256 (-7) }
            const protectedHeaderMap = new Map();
            protectedHeaderMap.set(1, -7); // alg: ES256
            const protectedHeaderBytes = cborEncoder.encode(protectedHeaderMap);

            const unprotectedHeaderMap = new Map();
            // TODO: If we need x5chain in unprotected header for validation to pass "signingCredential.untrusted", add it here.
            // But for now, focus on fixing parsing error.

            const coseStructure = [
                protectedHeaderBytes,
                unprotectedHeaderMap,
                null, // Detached payload
                rawSignature
            ];

            // Tag 18 (COSE_Sign1)
            return cborEncoder.encode(new Tag(coseStructure, 18));
        };

        const credentialHolder = CallbackCredentialHolder.newCallbackCredentialHolder(
            1024, // reserve size
            "cawg.x509.cose", // sig_type
            credentialHolderCallback
        );

        const identityBuilder = await IdentityAssertionBuilder.identityBuilderForCredentialHolder(credentialHolder);
        identityBuilder.addRoles(["cawg.creator"]);

        const identitySigner = await (async () => {
            // Wraps the main signer with identity assertion support
            console.log("DEBUG: Creating IdentityAssertionSigner with native handle...");
            const is = IdentityAssertionSigner.new(signer.getHandle());
            is.addIdentityAssertion(identityBuilder);
            return is;
        })();

        // 6. Prepare Manifest
        const manifestDefinition = {
            claim_generator: claimGenerator,
            format: targetMimeType,
            assertions: [
                {
                    label: "c2pa.actions",
                    data: { actions: [{ action: "c2pa.created" }] }
                }
                // stds.schema-org.CreativeWork removed as identity now carries author info via CAWG
            ]
        };

        // 7. Sign
        console.log("🔐 Initializing Builder and Signing with Identity Assertion...");
        const builder = Builder.withJson(manifestDefinition);

        await builder.signAsync(
            identitySigner, // Pass the JS wrapper (Builder will call .getHandle())
            { path: tempInput },
            { path: tempOutput }
        );

        console.log(`✅ Signed. Uploading to ${signedBucketName}...`);

        await storage.bucket(signedBucketName).upload(tempOutput, {
            destination: fileName,
        });

    } catch (err) {
        console.error(`❌ Error: ${err.message}`);
        console.error(err);
    } finally {
        if (fs.existsSync(tempInput)) fs.unlinkSync(tempInput);
        if (fs.existsSync(tempOutput)) fs.unlinkSync(tempOutput);
    }
});
