import * as cryptoHelper from './cryptoHelper.js';
import forge from 'node-forge';

async function runTests() {
  console.log('==================================================');
  console.log('STARTING CRYPTOGRAPHIC VERIFICATION TEST SUITE');
  console.log('==================================================\n');

  let testsPassed = 0;
  let testsFailed = 0;

  function assert(condition, message) {
    if (condition) {
      console.log(`[PASS] ${message}`);
      testsPassed++;
    } else {
      console.error(`[FAIL] ${message}`);
      testsFailed++;
    }
  }

  try {
    // ----------------------------------------------------
    // TEST 1: Keypair Generation
    // ----------------------------------------------------
    console.log('--- Test 1: RSA Keypair Generation ---');
    const senderKeyPair = await cryptoHelper.generateKeyPair(2048);
    const recipientKeyPair = await cryptoHelper.generateKeyPair(2048);
    assert(senderKeyPair.privateKey && senderKeyPair.publicKey, 'Sender keys generated successfully.');
    assert(recipientKeyPair.privateKey && recipientKeyPair.publicKey, 'Recipient keys generated successfully.');

    // ----------------------------------------------------
    // TEST 2: Certificate Authority Creation
    // ----------------------------------------------------
    console.log('\n--- Test 2: CA Certificate Creation ---');
    const caKeyPair = await cryptoHelper.generateKeyPair(2048);
    const caSubject = {
      commonName: 'Test Root CA',
      organizationName: 'Unit Test Organization',
      countryName: 'US'
    };
    const caCert = cryptoHelper.createCACertificate(caKeyPair, caSubject, 365);
    assert(caCert !== null, 'CA Root certificate created.');
    assert(caCert.subject.getField('CN').value === 'Test Root CA', 'CA CN matches.');
    assert(caCert.issuer.getField('CN').value === 'Test Root CA', 'CA is self-signed.');

    // ----------------------------------------------------
    // TEST 3: Client Certificate Issuance
    // ----------------------------------------------------
    console.log('\n--- Test 3: Client Certificate Issuance ---');
    const senderSubject = {
      commonName: 'Whistleblower Client',
      organizationName: 'Security Testing',
      emailAddress: 'client@secure.onion'
    };
    const senderCert = cryptoHelper.createClientCertificate(
      senderKeyPair.publicKey,
      caKeyPair.privateKey,
      caCert,
      senderSubject,
      '002',
      365
    );
    assert(senderCert !== null, 'Client certificate issued by CA.');
    assert(senderCert.subject.getField('CN').value === 'Whistleblower Client', 'Client CN matches.');
    assert(senderCert.issuer.getField('CN').value === 'Test Root CA', 'Client issuer matches CA CN.');
    
    // Verify trust chain signature
    const isChainTrusted = caCert.verify(senderCert);
    assert(isChainTrusted === true, 'Client certificate signature verified against CA certificate.');

    // Generate Recipient Certificate
    const recipientCert = cryptoHelper.createClientCertificate(
      recipientKeyPair.publicKey,
      caKeyPair.privateKey,
      caCert,
      {
        commonName: 'Journalist Recipient',
        organizationName: 'Security Testing'
      },
      '003',
      365
    );
    assert(recipientCert !== null, 'Recipient certificate issued by CA.');


    // ----------------------------------------------------
    // TEST 4: PKCS#12 Keystore Export and Import
    // ----------------------------------------------------
    console.log('\n--- Test 4: PKCS#12 Keystore Operations ---');
    const password = 'keystore_password_123';
    const p12Bytes = cryptoHelper.exportToPKCS12(senderKeyPair.privateKey, senderCert, caCert, password);
    assert(p12Bytes instanceof Uint8Array && p12Bytes.length > 0, 'Keystore successfully exported to PKCS#12 byte array.');

    const imported = cryptoHelper.importFromPKCS12(p12Bytes.buffer, password);
    assert(imported.privateKey !== null, 'Private key successfully extracted from PKCS#12.');
    assert(imported.certificate !== null, 'Client certificate successfully extracted from PKCS#12.');
    assert(imported.certificate.subject.getField('CN').value === 'Whistleblower Client', 'Imported CN matches.');
    assert(imported.caCertificate !== null, 'CA Root certificate successfully extracted from PKCS#12.');

    // Test import with incorrect password
    try {
      cryptoHelper.importFromPKCS12(p12Bytes.buffer, 'wrong_password');
      assert(false, 'Should throw error with wrong password.');
    } catch (e) {
      assert(true, 'Failed to import with wrong password (expected error thrown: ' + e.message + ').');
    }

    // ----------------------------------------------------
    // TEST 5: JPEG EXIF Metadata Stripping
    // ----------------------------------------------------
    console.log('\n--- Test 5: JPEG EXIF Metadata Stripping ---');
    // Simulate a JPEG file structure: SOI + APP1 (EXIF) + SOS + EOI
    // SOI: FF D8
    // APP1 Segment: FF E1 [Length: 00 08] [Data: 45 78 69 66 00 00]
    // SOS Segment: FF DA [Length: 00 04] [Data: 01 02]
    // EOI: FF D9
    const fakeJpegBytes = new Uint8Array([
      0xFF, 0xD8,                  // SOI
      0xFF, 0xE1, 0x00, 0x0A,      // APP1 Marker (Length = 10 bytes)
      0x45, 0x78, 0x69, 0x66, 0x00, 0x00, // EXIF header payload
      0xFF, 0xDA, 0x00, 0x06,      // SOS Marker (Length = 6 bytes)
      0xAA, 0xBB, 0xCC, 0xDD,      // Raw scan data
      0xFF, 0xD9                   // EOI
    ]);

    const strippedBytes = cryptoHelper.stripJpegExif(fakeJpegBytes);
    
    // Check if the APP1 marker (FF E1) is gone but others remain
    let hasAPP1 = false;
    for (let i = 0; i < strippedBytes.length - 1; i++) {
      if (strippedBytes[i] === 0xFF && strippedBytes[i+1] === 0xE1) {
        hasAPP1 = true;
      }
    }
    assert(!hasAPP1, 'APP1 EXIF metadata marker was stripped successfully.');
    assert(strippedBytes[0] === 0xFF && strippedBytes[1] === 0xD8, 'SOI marker preserved.');
    assert(strippedBytes[strippedBytes.length - 2] === 0xFF && strippedBytes[strippedBytes.length - 1] === 0xD9, 'EOI marker preserved.');

    // ----------------------------------------------------
    // TEST 6: Traffic Volume Obfuscation (Padding)
    // ----------------------------------------------------
    console.log('\n--- Test 6: Traffic Size Obfuscation (Padding) ---');
    const samplePayload = new TextEncoder().encode('Highly confidential document detailing government surveillance.');
    const padded = cryptoHelper.addRandomPadding(samplePayload);
    assert(padded.length > samplePayload.length + 4, `Random padding added. Length expanded from ${samplePayload.length} to ${padded.length} bytes.`);

    const unpadded = cryptoHelper.removeRandomPadding(padded);
    const restoredText = new TextDecoder().decode(unpadded);
    assert(restoredText === 'Highly confidential document detailing government surveillance.', 'Padding removed and original payload fully restored.');

    // ----------------------------------------------------
    // TEST 7: Hybrid Encryption and Verification (Happy Path)
    // ----------------------------------------------------
    console.log('\n--- Test 7: Secure Hybrid Exchange ---');
    const fileContent = new TextEncoder().encode('Top secret leaks from whistleblower.');
    
    // Encrypt
    const securePkgJson = cryptoHelper.encryptAndSign(
      fileContent,
      senderKeyPair.privateKey,
      senderCert,
      recipientCert,
      true, // strip metadata
      true  // add padding
    );
    assert(securePkgJson !== null, 'Secure package JSON compiled.');

    // Decrypt
    const decryptedResult = cryptoHelper.decryptAndVerify(
      securePkgJson,
      recipientKeyPair.privateKey,
      caCert,
      [] // CRL list
    );

    const decryptedText = new TextDecoder().decode(decryptedResult.fileBytes);
    assert(decryptedText === 'Top secret leaks from whistleblower.', 'Decrypted payload matches original.');
    assert(decryptedResult.signatureVerified === true, 'Digital signature validated (authenticity & non-repudiation).');
    assert(decryptedResult.certStatus.valid === true && decryptedResult.certStatus.trusted === true, 'Sender certificate verified against trusted Root CA.');

    // ----------------------------------------------------
    // TEST 8: Attack Simulator - Tampering
    // ----------------------------------------------------
    console.log('\n--- Test 8: Attack Simulator - Tampering ---');
    const pkgObj = JSON.parse(securePkgJson);
    
    // Modify one byte of the ciphertext
    const ciphertextBytes = forge.util.decode64(pkgObj.ciphertext);
    const tamperedCiphertext = ciphertextBytes.substring(0, ciphertextBytes.length - 1) + 
      String.fromCharCode(ciphertextBytes.charCodeAt(ciphertextBytes.length - 1) ^ 0x01);
    pkgObj.ciphertext = forge.util.encode64(tamperedCiphertext);
    const tamperedPkgJson = JSON.stringify(pkgObj);

    try {
      cryptoHelper.decryptAndVerify(tamperedPkgJson, recipientKeyPair.privateKey, caCert, []);
      assert(false, 'Should have failed decryption due to tampered ciphertext.');
    } catch (e) {
      assert(e.message.includes('AES-GCM') || e.message.includes('Integrity'), 'Tampered package successfully detected and blocked by AES-GCM Integrity Check.');
    }

    // ----------------------------------------------------
    // TEST 9: Attack Simulator - MITM (Untrusted CA)
    // ----------------------------------------------------
    console.log('\n--- Test 9: Attack Simulator - MITM (Untrusted CA) ---');
    // Attacker generates their own keypair and self-signs a cert
    const attackerKeyPair = await cryptoHelper.generateKeyPair(2048);
    const attackerCAKeyPair = await cryptoHelper.generateKeyPair(2048);
    const attackerCACert = cryptoHelper.createCACertificate(attackerCAKeyPair, { commonName: 'Fake CA' });
    const attackerCert = cryptoHelper.createClientCertificate(
      attackerKeyPair.publicKey,
      attackerCAKeyPair.privateKey,
      attackerCACert,
      { commonName: 'Whistleblower Client' }, // Spoofed name
      '002'
    );

    // Attacker encrypts and signs package
    const attackerPkgJson = cryptoHelper.encryptAndSign(
      fileContent,
      attackerKeyPair.privateKey,
      attackerCert,
      recipientCert,
      true,
      true
    );

    // Recipient decrypts but checks against the trusted CA cert
    const mitmResult = cryptoHelper.decryptAndVerify(
      attackerPkgJson,
      recipientKeyPair.privateKey,
      caCert, // Trusted CA (Original CA)
      []
    );
    assert(mitmResult.certStatus.trusted === false, 'MITM Attack detected: Sender certificate issuer was flagged as untrusted.');

    // ----------------------------------------------------
    // TEST 10: Attack Simulator - Revoked Certificates (CRL)
    // ----------------------------------------------------
    console.log('\n--- Test 10: Attack Simulator - Revoked Certificate ---');
    const senderSerial = senderCert.serialNumber.toLowerCase();
    console.log('senderCert.serialNumber:', senderCert.serialNumber);
    console.log('senderSerial:', senderSerial);
    
    // Recipient decrypts and specifies sender certificate serial in CRL
    const revokedResult = cryptoHelper.decryptAndVerify(
      securePkgJson,
      recipientKeyPair.privateKey,
      caCert,
      [senderSerial] // CRL List containing sender serial
    );
    console.log('revokedResult.certStatus:', revokedResult.certStatus);
    assert(revokedResult.certStatus.valid === false && revokedResult.certStatus.reason.toLowerCase().includes('revoked'), 'Revoked certificate signature flagged and blocked.');

  } catch (err) {
    console.error('Unexpected test error occurred:', err);
    testsFailed++;
  }

  console.log('\n==================================================');
  console.log('TEST SUMMARY');
  console.log(`Passed: ${testsPassed}`);
  console.log(`Failed: ${testsFailed}`);
  console.log('==================================================');

  if (testsFailed > 0) {
    process.exit(1);
  } else {
    console.log('\nALL CRYPTOGRAPHIC PRIMITIVES AND ATTACK DEFENSES PASSED.');
    process.exit(0);
  }
}

runTests();
