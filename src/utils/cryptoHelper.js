import forge from 'node-forge';

/**
 * Helper to convert a binary string to a Uint8Array
 */
function binaryStringToUint8Array(binStr) {
  const arr = new Uint8Array(binStr.length);
  for (let i = 0; i < binStr.length; i++) {
    arr[i] = binStr.charCodeAt(i);
  }
  return arr;
}

/**
 * Helper to convert a Uint8Array to a binary string
 */
function uint8ArrayToBinaryString(uint8Array) {
  let str = '';
  const len = uint8Array.length;
  for (let i = 0; i < len; i++) {
    str += String.fromCharCode(uint8Array[i]);
  }
  return str;
}

/**
 * Helper to normalize serial numbers (strips leading zeros and non-hex chars)
 */
export function normalizeSerial(serial) {
  if (!serial) return '';
  let clean = String(serial).toLowerCase().replace(/[^0-9a-f]/g, '');
  clean = clean.replace(/^0+/, '');
  return clean === '' ? '0' : clean;
}


/**
 * 1. Keypair Generation
 * Generates an RSA keypair.
 * Since this is run in JS, it returns a Promise to prevent UI freezing.
 */
export function generateKeyPair(bits = 2048) {
  return new Promise((resolve, reject) => {
    forge.pki.rsa.generateKeyPair({ bits, workers: -1 }, (err, keypair) => {
      if (err) reject(err);
      else resolve(keypair);
    });
  });
}

/**
 * 2. Create X.509 CA Certificate
 * Generates a self-signed Root CA certificate.
 */
export function createCACertificate(caKeyPair, caSubject, validityDays = 365) {
  const cert = forge.pki.createCertificate();
  cert.publicKey = caKeyPair.publicKey;
  cert.serialNumber = '01' + forge.util.bytesToHex(forge.random.getBytesSync(8));
  
  // Set validity period
  cert.validity.notBefore = new Date();
  cert.validity.notAfter = new Date();
  cert.validity.notAfter.setDate(cert.validity.notBefore.getDate() + validityDays);

  // Set subject and issuer
  const attrs = [
    { name: 'commonName', value: caSubject.commonName || 'Root CA' },
    { name: 'countryName', value: caSubject.countryName || 'US' },
    { name: 'organizationName', value: caSubject.organizationName || 'Identity-Blinded Security' },
    { name: 'organizationalUnitName', value: caSubject.organizationalUnitName || 'Root Certificate Authority' }
  ];
  
  cert.setSubject(attrs);
  cert.setIssuer(attrs);

  // Set standard CA extensions
  cert.setExtensions([
    { name: 'basicConstraints', cA: true },
    { name: 'keyUsage', keyCertSign: true, cRLSign: true }
  ]);

  // Self-sign certificate
  cert.sign(caKeyPair.privateKey, forge.md.sha256.create());
  
  return cert;
}

/**
 * 3. Create X.509 Client Certificate
 * Generates a client certificate signed by the CA private key.
 */
export function createClientCertificate(clientPublicKey, caPrivateKey, caCertificate, clientSubject, serialNumber = null, validityDays = 365) {
  const cert = forge.pki.createCertificate();
  cert.publicKey = clientPublicKey;
  
  // Generate random serial number if not provided
  cert.serialNumber = serialNumber || forge.util.bytesToHex(forge.random.getBytesSync(8));
  
  cert.validity.notBefore = new Date();
  cert.validity.notAfter = new Date();
  cert.validity.notAfter.setDate(cert.validity.notBefore.getDate() + validityDays);

  // Set subject
  const subjectAttrs = [
    { name: 'commonName', value: clientSubject.commonName || 'User' },
    { name: 'countryName', value: clientSubject.countryName || 'US' },
    { name: 'organizationName', value: clientSubject.organizationName || 'Identity-Blinded Security' }
  ];
  if (clientSubject.emailAddress) {
    subjectAttrs.push({ name: 'emailAddress', value: clientSubject.emailAddress });
  }
  cert.setSubject(subjectAttrs);

  // Set issuer (from CA Certificate)
  cert.setIssuer(caCertificate.subject.attributes);

  // Set client extensions (key encipherment, digital signature)
  cert.setExtensions([
    { name: 'basicConstraints', cA: false },
    { name: 'keyUsage', digitalSignature: true, keyEncipherment: true, dataEncipherment: true },
    { name: 'extKeyUsage', clientAuth: true, emailProtection: true }
  ]);

  // Sign with CA Private Key
  cert.sign(caPrivateKey, forge.md.sha256.create());

  return cert;
}

/**
 * 4. Export Keystore to PKCS#12 (.p12)
 * Creates a password-protected PKCS#12 archive containing private key, certificate, and CA cert.
 */
export function exportToPKCS12(privateKey, certificate, caCertificate = null, password = '') {
  const certChain = [certificate];
  if (caCertificate) {
    certChain.push(caCertificate);
  }

  // Create new PKCS#12 store
  const p12Asn1 = forge.pkcs12.toPkcs12Asn1(privateKey, certChain, password, {
    generateLocalKeyId: true,
    friendlyName: certificate.subject.getField('CN').value,
    algorithm: '3des'
  });

  const p12Der = forge.asn1.toDer(p12Asn1).getBytes();
  return binaryStringToUint8Array(p12Der);
}

/**
 * 5. Import Keystore from PKCS#12 (.p12)
 * Parses a password-protected PKCS#12 archive.
 */
export function importFromPKCS12(p12ArrayBuffer, password = '') {
  const p12Der = uint8ArrayToBinaryString(new Uint8Array(p12ArrayBuffer));
  const p12Asn1 = forge.asn1.fromDer(p12Der);
  const p12 = forge.pkcs12.pkcs12FromAsn1(p12Asn1, false, password);

  // Retrieve certificate bags
  const certBags = p12.getBags({ bagType: forge.pki.oids.certBag });
  // Retrieve safe bags containing private keys
  const keyBags = p12.getBags({ bagType: forge.pki.oids.pkcs8ShroudedKeyBag });

  let privateKey = null;
  let certificate = null;
  let caCertificate = null;

  // Extract private key
  if (keyBags[forge.pki.oids.pkcs8ShroudedKeyBag] && keyBags[forge.pki.oids.pkcs8ShroudedKeyBag].length > 0) {
    privateKey = keyBags[forge.pki.oids.pkcs8ShroudedKeyBag][0].key;
  }

  // Extract certificate chain
  if (certBags[forge.pki.oids.certBag]) {
    const certs = certBags[forge.pki.oids.certBag].map(bag => bag.cert);
    // The first one is typically the client cert, second CA
    if (certs.length > 0) {
      certificate = certs[0];
    }
    if (certs.length > 1) {
      caCertificate = certs[1];
    }
  }

  if (!privateKey || !certificate) {
    throw new Error('Failed to extract private key or client certificate from keystore.');
  }

  return { privateKey, certificate, caCertificate };
}

/**
 * 6. Strip JPEG EXIF Metadata
 * Removes the APP1 segment (EXIF data) from a JPEG file.
 * JPEG starts with SOI: FF D8
 * Segments are structured as: FF [Marker Byte] [2 Bytes Length] [Payload]
 */
export function stripJpegExif(uint8Array) {
  // Check JPEG SOI header
  if (uint8Array.length < 4 || uint8Array[0] !== 0xFF || uint8Array[1] !== 0xD8) {
    return uint8Array; // Not a JPEG or too short, return unchanged
  }

  const cleanBytes = [];
  // Write SOI
  cleanBytes.push(0xFF, 0xD8);

  let i = 2;
  const len = uint8Array.length;

  while (i < len) {
    if (uint8Array[i] === 0xFF) {
      if (i + 1 >= len) break;
      const marker = uint8Array[i + 1];

      // SOI, EOI, and fill bytes
      if (marker === 0xD8) {
        i += 2;
        continue;
      }
      if (marker === 0xD9) {
        // End of Image
        cleanBytes.push(0xFF, 0xD9);
        break;
      }

      // Check if it has a length parameter (standard segments)
      if (i + 3 < len) {
        const segLength = (uint8Array[i + 2] << 8) + uint8Array[i + 3];
        
        // APP1 marker is 0xE1 (EXIF data, GPS, camera info)
        // APP2 (0xE2) might contain ICC profile or flashpix, but APP1 is main identifier
        // Let's strip APP1 (0xE1) and COM (0xFE, comment) to remove metadata
        if (marker === 0xE1 || marker === 0xFE) {
          // Skip this segment
          i += 2 + segLength;
        } else {
          // Copy this segment
          const segmentData = uint8Array.slice(i, i + 2 + segLength);
          for (let j = 0; j < segmentData.length; j++) {
            cleanBytes.push(segmentData[j]);
          }
          i += 2 + segLength;
        }
      } else {
        // Copy rest if segment length invalid
        cleanBytes.push(uint8Array[i]);
        i++;
      }
    } else {
      // Outside markers (e.g., Scan data starts after SOS marker 0xDA)
      // Copy remaining bytes directly since SOS scan data is raw entropy-coded data
      const remaining = uint8Array.slice(i);
      for (let j = 0; j < remaining.length; j++) {
        cleanBytes.push(remaining[j]);
      }
      break;
    }
  }

  return new Uint8Array(cleanBytes);
}

/**
 * 7. Add Random Padding
 * Appends random bytes to the data to prevent traffic size analysis.
 * Format:
 * [4 Bytes: Original Data Length] + [Original Data] + [Random Padding Bytes]
 */
export function addRandomPadding(uint8Array, blockSize = 1024) {
  const dataLen = uint8Array.length;
  
  // Choose a random padding size between 256 and 1024 bytes
  const randomPaddingSize = Math.floor(Math.random() * 769) + 256;
  const paddedTotalLen = dataLen + 4 + randomPaddingSize;

  const paddedBytes = new Uint8Array(paddedTotalLen);

  // 1. Write length of original data in first 4 bytes (big endian)
  paddedBytes[0] = (dataLen >> 24) & 0xFF;
  paddedBytes[1] = (dataLen >> 16) & 0xFF;
  paddedBytes[2] = (dataLen >> 8) & 0xFF;
  paddedBytes[3] = dataLen & 0xFF;

  // 2. Copy original data
  paddedBytes.set(uint8Array, 4);

  // 3. Generate random padding bytes
  const randomBytes = binaryStringToUint8Array(forge.random.getBytesSync(randomPaddingSize));
  paddedBytes.set(randomBytes, 4 + dataLen);

  return paddedBytes;
}

/**
 * 8. Remove Padding
 * Reads the length header and extracts the original data.
 */
export function removeRandomPadding(paddedUint8Array) {
  if (paddedUint8Array.length < 4) {
    throw new Error('Padded data is too short.');
  }

  // Read original length from first 4 bytes
  const dataLen = (paddedUint8Array[0] << 24) +
                  (paddedUint8Array[1] << 16) +
                  (paddedUint8Array[2] << 8) +
                  paddedUint8Array[3];

  if (dataLen < 0 || dataLen > paddedUint8Array.length - 4) {
    throw new Error('Invalid padding header. The package may be tampered with or corrupted.');
  }

  return paddedUint8Array.slice(4, 4 + dataLen);
}

/**
 * 9. Hybrid Encryption and Digital Signatures (Sender Flow)
 * Encrypts file data using AES-256-GCM and encrypts the session key with RSA-OAEP.
 * Signs the payload using RSA-PSS.
 */
export function encryptAndSign(fileBuffer, senderPrivateKey, senderCert, recipientCert, stripMetadata = true, addPadding = true) {
  let data = new Uint8Array(fileBuffer);

  // Step 1: Metadata Stripping
  if (stripMetadata) {
    data = stripJpegExif(data);
  }

  // Step 2: Blinding with padding
  let payloadBytes = data;
  if (addPadding) {
    payloadBytes = addRandomPadding(data);
  }

  // Convert payload to binary string for node-forge
  const plaintext = uint8ArrayToBinaryString(payloadBytes);

  // Step 3: Symmetric Encryption (AES-256-GCM)
  const sessionKey = forge.random.getBytesSync(32); // 256 bits
  const iv = forge.random.getBytesSync(12); // 96 bits IV for GCM

  const cipher = forge.cipher.createCipher('AES-GCM', sessionKey);
  cipher.start({ iv: iv });
  cipher.update(forge.util.createBuffer(plaintext));
  cipher.finish();

  const ciphertext = cipher.output.getBytes();
  const tag = cipher.mode.tag.getBytes();

  // Step 4: Asymmetric Encryption (RSA-OAEP) of session key
  const recipientPublicKey = recipientCert.publicKey;
  const encryptedSessionKey = recipientPublicKey.encrypt(sessionKey, 'RSA-OAEP', {
    md: forge.md.sha256.create(),
    mgf1: { md: forge.md.sha256.create() }
  });

  // Step 5: Digital Signature (RSA-PSS)
  // We sign the hash of the CIPHERTEXT to enable verification without prior decryption
  const md = forge.md.sha256.create();
  md.update(ciphertext);
  
  // RSA-PSS signature
  const pss = forge.pss.create({
    md: forge.md.sha256.create(),
    mgf: forge.mgf1.create({ md: forge.md.sha256.create() }),
    saltLength: 32
  });
  const signature = senderPrivateKey.sign(md, pss);

  // Convert certificate to PEM string
  const senderCertPem = forge.pki.certificateToPem(senderCert);

  // Package layout
  const securePackage = {
    version: '1.0',
    encryptedSessionKey: forge.util.encode64(encryptedSessionKey),
    iv: forge.util.encode64(iv),
    tag: forge.util.encode64(tag),
    ciphertext: forge.util.encode64(ciphertext),
    signature: forge.util.encode64(signature),
    senderCertPem: senderCertPem,
    padded: addPadding,
    metadataStripped: stripMetadata
  };

  return JSON.stringify(securePackage, null, 2);
}

export function serializeCertToPem(cert) {
  return forge.pki.certificateToPem(cert);
}

export function parsePemToCert(pem) {
  return forge.pki.certificateFromPem(pem);
}

export function serializeKeyToPem(privateKey) {
  return forge.pki.privateKeyToPem(privateKey);
}

export function parsePemToKey(pem) {
  return forge.pki.privateKeyFromPem(pem);
}

/**
 * 10. Decryption and Verification (Recipient Flow)
 * Decrypts the session key with RSA-OAEP, decrypts the file with AES-256-GCM,
 * verifies signature and sender's certificate.
 */
export function decryptAndVerify(securePackageJson, recipientPrivateKey, trustedCACert = null, crlList = []) {
  const pkg = JSON.parse(securePackageJson);

  if (pkg.version !== '1.0') {
    throw new Error('Unsupported package version.');
  }

  const encryptedSessionKey = forge.util.decode64(pkg.encryptedSessionKey);
  const iv = forge.util.decode64(pkg.iv);
  const tag = forge.util.decode64(pkg.tag);
  const ciphertext = forge.util.decode64(pkg.ciphertext);
  const signature = forge.util.decode64(pkg.signature);
  const senderCertPem = pkg.senderCertPem;

  let senderCert = null;
  if (senderCertPem) {
    try {
      senderCert = forge.pki.certificateFromPem(senderCertPem);
    } catch (e) {
      console.error('Failed to parse sender certificate from package PEM', e);
    }
  }

  // Step 1: Certificate Validation & CRL Check
  let certStatus = {
    valid: true,
    trusted: false,
    reason: ''
  };

  if (senderCert) {
    try {
      const now = new Date();
      // Check validity dates
      if (now < senderCert.validity.notBefore || now > senderCert.validity.notAfter) {
        certStatus.valid = false;
        certStatus.reason = 'Certificate is expired or not yet valid.';
      }

      // Check Revocation List
      const serialStr = normalizeSerial(senderCert.serialNumber);
      const isRevoked = crlList.some(revokedSerial => normalizeSerial(revokedSerial) === serialStr);
      if (isRevoked) {
        certStatus.valid = false;
        certStatus.reason = 'Certificate has been revoked by CA.';
      }

      // Verify Trust Chain
      if (trustedCACert) {
        try {
          certStatus.trusted = trustedCACert.verify(senderCert);
          if (!certStatus.trusted) {
            certStatus.reason = 'Certificate signature verification failed against trusted CA.';
          }
        } catch (e) {
          certStatus.trusted = false;
          certStatus.reason = 'Certificate chain verification error: ' + e.message;
        }
      } else {
        certStatus.reason = 'No trusted CA certificate loaded to verify trust chain.';
      }
    } catch (err) {
      certStatus.valid = false;
      certStatus.reason = 'Error parsing certificate fields: ' + err.message;
    }
  } else {
    certStatus.valid = false;
    certStatus.reason = 'No sender certificate found in the package.';
  }

  // Step 2: Verify Digital Signature of Ciphertext
  let signatureVerified = false;
  if (senderCert) {
    try {
      const md = forge.md.sha256.create();
      md.update(ciphertext);
      const pss = forge.pss.create({
        md: forge.md.sha256.create(),
        mgf: forge.mgf1.create({ md: forge.md.sha256.create() }),
        saltLength: 32
      });
      signatureVerified = senderCert.publicKey.verify(md.digest().getBytes(), signature, pss);
    } catch (e) {
      console.error('Signature verification threw exception', e);
      signatureVerified = false;
    }
  }

  // Step 3: Decrypt Session Key (RSA-OAEP)
  let decryptedSessionKey;
  try {
    decryptedSessionKey = recipientPrivateKey.decrypt(encryptedSessionKey, 'RSA-OAEP', {
      md: forge.md.sha256.create(),
      mgf1: { md: forge.md.sha256.create() }
    });
  } catch (err) {
    throw new Error('Failed to decrypt session key. Correct private key is required. Details: ' + err.message);
  }

  // Step 4: Decrypt Ciphertext (AES-256-GCM)
  // This automatically verifies the integrity of the data using the tag
  const decipher = forge.cipher.createDecipher('AES-GCM', decryptedSessionKey);
  decipher.start({ iv: iv, tag: forge.util.createBuffer(tag) });
  decipher.update(forge.util.createBuffer(ciphertext));
  
  const decryptSuccess = decipher.finish();
  if (!decryptSuccess) {
    throw new Error('Integrity Check Failed: Decrypted file failed AES-GCM authentication. The ciphertext or authentication tag has been tampered with.');
  }

  const plaintext = decipher.output.getBytes();
  let decryptedBytes = binaryStringToUint8Array(plaintext);

  // Step 5: Remove Padding
  if (pkg.padded) {
    decryptedBytes = removeRandomPadding(decryptedBytes);
  }

  return {
    fileBytes: decryptedBytes,
    signatureVerified,
    certStatus,
    senderCert
  };
}
