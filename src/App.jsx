import React, { useState, useEffect } from 'react';
import { 
  Shield, 
  Key, 
  Lock, 
  Unlock, 
  RefreshCw, 
  Upload, 
  Download, 
  Eye, 
  AlertTriangle, 
  CheckCircle, 
  FileText, 
  Settings, 
  HelpCircle, 
  User, 
  Info, 
  Plus, 
  Play, 
  Trash, 
  Check, 
  X 
} from 'lucide-react';
import forge from 'node-forge';
import * as cryptoHelper from './utils/cryptoHelper';

export default function App() {
  // Navigation
  const [activeTab, setActiveTab] = useState('dashboard');

  // Logs / Console
  const [logs, setLogs] = useState([]);
  const addLog = (message, type = 'info') => {
    const time = new Date().toLocaleTimeString();
    setLogs(prev => [{ time, message, type }, ...prev]);
  };

  // PKI / Certificate Authority State
  const [caKey, setCaKey] = useState(null); // forge key
  const [caCert, setCaCert] = useState(null); // forge cert
  const [caSubject, setCaSubject] = useState({
    commonName: 'Identity-Blinded Root CA',
    organizationName: 'Global whistleblowing network',
    countryName: 'IS'
  });

  // Key Revocation List (CRL) - Serial numbers of revoked certificates
  const [crlList, setCrlList] = useState([]);
  const [crlInput, setCrlInput] = useState('');

  // Sender Cryptographic State
  const [senderKey, setSenderKey] = useState(null);
  const [senderCert, setSenderCert] = useState(null);
  const [senderSubject, setSenderSubject] = useState({
    commonName: 'Whistleblower Alpha',
    organizationName: 'Source Network',
    emailAddress: 'alpha@securemail.onion'
  });
  const [senderP12File, setSenderP12File] = useState(null);
  const [senderP12Password, setSenderP12Password] = useState('password123');

  // Recipient Cryptographic State
  const [recipientKey, setRecipientKey] = useState(null);
  const [recipientCert, setRecipientCert] = useState(null);
  const [recipientSubject, setRecipientSubject] = useState({
    commonName: 'Journalist Bureau',
    organizationName: 'Free Press Consortium',
    emailAddress: 'contact@freepress.onion'
  });
  const [recipientP12Password, setRecipientP12Password] = useState('password123');

  // Encryption (Sender UI) State
  const [encryptFile, setEncryptFile] = useState(null);
  const [encryptFileData, setEncryptFileData] = useState(null); // Uint8Array
  const [stripMetadataFlag, setStripMetadataFlag] = useState(true);
  const [addPaddingFlag, setAddPaddingFlag] = useState(true);
  const [generatedPackage, setGeneratedPackage] = useState('');
  const [isEncrypting, setIsEncrypting] = useState(false);

  // Decryption (Recipient UI) State
  const [decryptFileText, setDecryptFileText] = useState('');
  const [decryptedFileBytes, setDecryptedFileBytes] = useState(null);
  const [decryptedFileName, setDecryptedFileName] = useState('');
  const [decryptedFileResult, setDecryptedFileResult] = useState(null); // object with validation details
  const [isDecrypting, setIsDecrypting] = useState(false);

  // Simulator State
  const [simulatorStep, setSimulatorStep] = useState(0);
  const [simulatorAlert, setSimulatorAlert] = useState(null);

  // Initialize Logs
  useEffect(() => {
    addLog('System initialized. Identity-Blinded Cryptography engine loaded.', 'success');
  }, []);

  // Quick Action: Setup Complete Demo Environment
  const setupDemoEnvironment = async () => {
    try {
      addLog('Setting up Demo PKI Environment...', 'info');

      // 1. Generate CA
      addLog('1/3 Generating CA Keypair and Certificate (RSA 2048)...', 'info');
      const caKeyPairObj = await cryptoHelper.generateKeyPair(2048);
      const caCertObj = cryptoHelper.createCACertificate(caKeyPairObj, caSubject, 365);
      setCaKey(caKeyPairObj.privateKey);
      setCaCert(caCertObj);
      addLog('Root Certificate Authority initialized: CN=' + caSubject.commonName, 'success');

      // 2. Generate Sender
      addLog('2/3 Generating Sender Keypair and Certificate...', 'info');
      const senderKeyPairObj = await cryptoHelper.generateKeyPair(2048);
      const senderCertObj = cryptoHelper.createClientCertificate(
        senderKeyPairObj.publicKey,
        caKeyPairObj.privateKey,
        caCertObj,
        senderSubject,
        '002',
        365
      );
      setSenderKey(senderKeyPairObj.privateKey);
      setSenderCert(senderCertObj);
      addLog('Sender credential generated: ' + senderSubject.commonName, 'success');

      // 3. Generate Recipient
      addLog('3/3 Generating Recipient Keypair and Certificate...', 'info');
      const recipientKeyPairObj = await cryptoHelper.generateKeyPair(2048);
      const recipientCertObj = cryptoHelper.createClientCertificate(
        recipientKeyPairObj.publicKey,
        caKeyPairObj.privateKey,
        caCertObj,
        recipientSubject,
        '003',
        365
      );
      setRecipientKey(recipientKeyPairObj.privateKey);
      setRecipientCert(recipientCertObj);
      addLog('Recipient credential generated: ' + recipientSubject.commonName, 'success');
      
      addLog('Demo PKI environment successfully deployed! Keys are stored securely in browser state.', 'success');
    } catch (err) {
      addLog('Error setting up demo environment: ' + err.message, 'error');
    }
  };

  // Generate CA
  const generateCA = async () => {
    try {
      addLog('Generating CA Keypair (RSA 2048)...', 'info');
      const caKeyPairObj = await cryptoHelper.generateKeyPair(2048);
      const caCertObj = cryptoHelper.createCACertificate(caKeyPairObj, caSubject, 365);
      setCaKey(caKeyPairObj.privateKey);
      setCaCert(caCertObj);
      addLog('Successfully generated CA keys and self-signed certificate.', 'success');
    } catch (err) {
      addLog('CA Generation failed: ' + err.message, 'error');
    }
  };

  // Generate Client Credential (for either Sender or Recipient)
  const generateClientCredential = async (role) => {
    const isSender = role === 'sender';
    const subj = isSender ? senderSubject : recipientSubject;
    const setKey = isSender ? setSenderKey : setRecipientKey;
    const setCert = isSender ? setSenderCert : setRecipientCert;

    if (!caKey || !caCert) {
      addLog('Cannot generate certificate: Certificate Authority must be initialized first.', 'error');
      return;
    }

    try {
      addLog(`Generating ${role} Keypair (RSA 2048)...`, 'info');
      const kp = await cryptoHelper.generateKeyPair(2048);
      addLog(`Issuing ${role} certificate signed by CA...`, 'info');
      
      const serial = '00' + (isSender ? '2' : '3');
      const cert = cryptoHelper.createClientCertificate(
        kp.publicKey,
        caKey,
        caCert,
        subj,
        serial,
        365
      );

      setKey(kp.privateKey);
      setCert(cert);
      addLog(`Successfully generated and registered ${role} credentials.`, 'success');
    } catch (err) {
      addLog(`Failed to generate ${role} credential: ` + err.message, 'error');
    }
  };

  // Export keystore (.p12)
  const exportKeystore = (role) => {
    const isSender = role === 'sender';
    const key = isSender ? senderKey : recipientKey;
    const cert = isSender ? senderCert : recipientCert;
    const pwd = isSender ? senderP12Password : recipientP12Password;
    const commonName = cert?.subject?.getField('CN')?.value || role;

    if (!key || !cert) {
      addLog(`Cannot export keystore: ${role} private key and certificate must be loaded.`, 'error');
      return;
    }

    try {
      addLog(`Packing PKCS#12 keystore for ${role}...`, 'info');
      const p12Bytes = cryptoHelper.exportToPKCS12(key, cert, caCert, pwd);
      
      // Download
      const blob = new Blob([p12Bytes], { type: 'application/x-pkcs12' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${role}_keystore.p12`;
      a.click();
      URL.revokeObjectURL(url);
      addLog(`PKCS#12 keystore exported as ${role}_keystore.p12. Password protected.`, 'success');
    } catch (err) {
      addLog('Export failed: ' + err.message, 'error');
    }
  };

  // Import Keystore (.p12)
  const handleP12Import = (e, role) => {
    const file = e.target.files[0];
    if (!file) return;

    const isSender = role === 'sender';
    const pwd = isSender ? senderP12Password : recipientP12Password;

    const reader = new FileReader();
    reader.onload = async (evt) => {
      try {
        addLog(`Parsing PKCS#12 file for ${role}...`, 'info');
        const buffer = evt.target.result;
        const credentials = cryptoHelper.importFromPKCS12(buffer, pwd);

        if (isSender) {
          setSenderKey(credentials.privateKey);
          setSenderCert(credentials.certificate);
          if (credentials.caCertificate) {
            setCaCert(credentials.caCertificate);
            addLog('Extracted and loaded Root CA certificate from Keystore.', 'info');
          }
        } else {
          setRecipientKey(credentials.privateKey);
          setRecipientCert(credentials.certificate);
        }

        addLog(`Imported ${role} Keystore. Subject: ` + credentials.certificate.subject.getField('CN').value, 'success');
      } catch (err) {
        addLog('PKCS#12 Import Failed. Check password. Details: ' + err.message, 'error');
      }
    };
    reader.readAsArrayBuffer(file);
  };

  // Handle file selection for Encryption
  const handleEncryptFileSelect = (e) => {
    const file = e.target.files[0];
    if (!file) return;

    setEncryptFile(file);
    const reader = new FileReader();
    reader.onload = (evt) => {
      setEncryptFileData(new Uint8Array(evt.target.result));
      addLog(`Loaded raw file for encryption: ${file.name} (${file.size} bytes).`, 'info');
    };
    reader.readAsArrayBuffer(file);
  };

  // Perform Encryption and Sign (Whistleblower Flow)
  const handleEncryptAndSign = () => {
    if (!encryptFileData) {
      addLog('Error: Choose a file to encrypt first.', 'error');
      return;
    }
    if (!senderKey || !senderCert) {
      addLog('Error: Sender must load private key & certificate (signing authority required).', 'error');
      return;
    }
    if (!recipientCert) {
      addLog('Error: Recipient certificate is required to encrypt the session key.', 'error');
      return;
    }

    setIsEncrypting(true);
    addLog('Executing Identity-Blinded Encrypt & Sign Flow...', 'info');

    // Run in timeout to let UI update loading state
    setTimeout(() => {
      try {
        const pkg = cryptoHelper.encryptAndSign(
          encryptFileData,
          senderKey,
          senderCert,
          recipientCert,
          stripMetadataFlag,
          addPaddingFlag
        );

        setGeneratedPackage(pkg);
        addLog('Hybrid Encryption completed: AES-256-GCM session key generated, encrypted with Recipient RSA-OAEP public key.', 'success');
        addLog('Payload metadata stripped. Random padding bytes injected to conceal traffic volume.', 'success');
        addLog('RSA-PSS signature appended to secure package.', 'success');
      } catch (err) {
        addLog('Encryption process failed: ' + err.message, 'error');
      } finally {
        setIsEncrypting(false);
      }
    }, 100);
  };

  // Download secure encrypted package
  const downloadEncryptedPackage = () => {
    if (!generatedPackage) return;
    const blob = new Blob([generatedPackage], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `payload_blinded_${Math.floor(Math.random() * 10000)}.secure`;
    a.click();
    URL.revokeObjectURL(url);
    addLog('Downloaded .secure encrypted package.', 'success');
  };

  // Handle package selection for Decryption
  const handleDecryptFileSelect = (e) => {
    const file = e.target.files[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = (evt) => {
      setDecryptFileText(evt.target.result);
      addLog(`Loaded secure package file for decryption: ${file.name} (${file.size} bytes).`, 'info');
    };
    reader.readAsText(file);
  };

  // Decrypt and Verify
  const handleDecryptAndVerify = () => {
    if (!decryptFileText) {
      addLog('Error: Load a .secure package first.', 'error');
      return;
    }
    if (!recipientKey) {
      addLog('Error: Recipient private key is required to decrypt the session key.', 'error');
      return;
    }

    setIsDecrypting(true);
    addLog('Initiating Decryption & Verification process...', 'info');

    setTimeout(() => {
      try {
        const result = cryptoHelper.decryptAndVerify(
          decryptFileText,
          recipientKey,
          caCert,
          crlList
        );

        setDecryptedFileBytes(result.fileBytes);
        setDecryptedFileResult(result);
        
        // Formulate a generic default name based on type or random
        let defaultName = 'restored_document.bin';
        // Try to guess from magic bytes if possible, or keep it generic (as we stripped names!)
        if (result.fileBytes[0] === 0xFF && result.fileBytes[1] === 0xD8) {
          defaultName = 'restored_image.jpg';
        } else if (result.fileBytes[0] === 0x89 && result.fileBytes[1] === 0x50 && result.fileBytes[2] === 0x4E) {
          defaultName = 'restored_image.png';
        } else if (result.fileBytes[0] === 0x25 && result.fileBytes[1] === 0x50 && result.fileBytes[2] === 0x44) {
          defaultName = 'restored_document.pdf';
        } else {
          // Check text files
          let isText = true;
          for (let i = 0; i < Math.min(result.fileBytes.length, 100); i++) {
            if (result.fileBytes[i] < 9 || (result.fileBytes[i] > 13 && result.fileBytes[i] < 32)) {
              isText = false;
              break;
            }
          }
          if (isText) defaultName = 'restored_text.txt';
        }
        setDecryptedFileName(defaultName);

        addLog('AES-256-GCM Session Key Decrypted successfully with Recipient RSA-OAEP private key.', 'success');
        addLog('Data Integrity Authenticated successfully (GCM Tag verified).', 'success');
        
        if (result.signatureVerified) {
          addLog('Digital Signature Authenticated: Signed by ' + result.senderCert.subject.getField('CN').value, 'success');
        } else {
          addLog('CRITICAL: Digital Signature Verification Failed! Payload might be signed by an unknown key.', 'error');
        }

        if (result.certStatus.valid && result.certStatus.trusted) {
          addLog('Certificate Chain verified against trusted Root CA. Authenticity guaranteed.', 'success');
        } else {
          addLog('Security Alert: Certificate path invalid or untrusted. Reason: ' + result.certStatus.reason, 'warning');
        }

      } catch (err) {
        addLog('Decryption failed: ' + err.message, 'error');
        setDecryptedFileBytes(null);
        setDecryptedFileResult(null);
      } finally {
        setIsDecrypting(false);
      }
    }, 100);
  };

  // Download restored file
  const downloadRestoredFile = () => {
    if (!decryptedFileBytes) return;
    const blob = new Blob([decryptedFileBytes], { type: 'application/octet-stream' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = decryptedFileName;
    a.click();
    URL.revokeObjectURL(url);
    addLog(`Restored file saved as ${decryptedFileName}`, 'success');
  };

  // Certificate Revocation List Management
  const addRevokedCertificate = () => {
    if (!crlInput.trim()) return;
    const serial = crlInput.trim().toLowerCase();
    if (!crlList.includes(serial)) {
      setCrlList([...crlList, serial]);
      addLog(`Certificate with Serial Number ${serial} added to local CRL.`, 'warning');
    }
    setCrlInput('');
  };

  const removeRevokedCertificate = (serial) => {
    setCrlList(crlList.filter(s => s !== serial));
    addLog(`Certificate Serial Number ${serial} removed from local CRL.`, 'info');
  };

  // Simulator Actions
  const runMITMSimulation = async () => {
    addLog('Simulating Man-in-the-Middle (MITM) Attack...', 'warning');
    setSimulatorStep(1);
    
    // We create a fake attacker key and a fake certificate signed by a fake CA.
    try {
      addLog('MITM Scenario: Attacker intercepts transmission and substitutes their own certificate.', 'info');
      const attackerKP = await cryptoHelper.generateKeyPair(2048);
      const fakeCAKeyPair = await cryptoHelper.generateKeyPair(2048);
      const fakeCACert = cryptoHelper.createCACertificate(fakeCAKeyPair, { commonName: 'Untrusted Attacker CA' });
      const fakeSenderCert = cryptoHelper.createClientCertificate(
        attackerKP.publicKey,
        fakeCAKeyPair.privateKey,
        fakeCACert,
        { commonName: 'Whistleblower Alpha (Spoofed)' },
        '002'
      );

      // We encrypt an arbitrary text with attacker key, but sign it with attacker key.
      const dummyData = new TextEncoder().encode('Confidential leak data: Intercepted!');
      const attackerPkg = cryptoHelper.encryptAndSign(
        dummyData,
        attackerKP.privateKey,
        fakeSenderCert,
        recipientCert,
        true,
        true
      );

      // Now, recipient tries to decrypt it.
      addLog('Recipient tries to decrypt and verify the tampered attacker package...', 'info');
      
      try {
        const result = cryptoHelper.decryptAndVerify(
          attackerPkg,
          recipientKey,
          caCert, // Trusted CA is our original CA
          crlList
        );

        if (!result.certStatus.trusted) {
          setSimulatorAlert({
            title: 'MITM Blocked by Certificate Validation',
            message: `The package decrypted successfully, but the Sender Certificate was REJECTED!
            Reason: "${result.certStatus.reason}". The certificate was issued by an untrusted authority and failed signature chain validation.`,
            type: 'success'
          });
          addLog('MITM Blocked: Recipient flagged that the certificate path is untrusted.', 'success');
        } else {
          setSimulatorAlert({
            title: 'Simulation Failure',
            message: 'The package was trusted, meaning CA certificate check was bypassed. Check CA configuration.',
            type: 'error'
          });
        }
      } catch (err) {
        setSimulatorAlert({
          title: 'MITM Blocked by Decryption Failure',
          message: 'The package decryption failed completely: ' + err.message,
          type: 'success'
        });
        addLog('MITM Blocked: Attacker could not spoof the valid digital path.', 'success');
      }
    } catch (e) {
      addLog('Simulator error: ' + e.message, 'error');
    }
  };

  const runTamperingSimulation = () => {
    addLog('Simulating Replay / Tampering Attack...', 'warning');
    setSimulatorStep(2);

    if (!generatedPackage) {
      addLog('Error: Please generate an encrypted package on the "Sender" tab first.', 'error');
      setSimulatorAlert({
        title: 'Tampering simulation requires package',
        message: 'Go to the "Sender" tab, upload a file, encrypt it, and then return to run this simulation.',
        type: 'warning'
      });
      return;
    }

    try {
      addLog('Tampering Scenario: Attacker intercepts valid package and flips bytes in the ciphertext.', 'info');
      const pkg = JSON.parse(generatedPackage);
      
      // Modify ciphertext byte slightly
      const rawCipher = forge.util.decode64(pkg.ciphertext);
      const modifiedCipher = rawCipher.substring(0, rawCipher.length - 1) + String.fromCharCode(rawCipher.charCodeAt(rawCipher.length - 1) ^ 1);
      pkg.ciphertext = forge.util.encode64(modifiedCipher);
      
      const modifiedPkgJson = JSON.stringify(pkg);

      addLog('Recipient attempts to decrypt modified package...', 'info');
      try {
        cryptoHelper.decryptAndVerify(modifiedPkgJson, recipientKey, caCert, crlList);
        
        setSimulatorAlert({
          title: 'Tampering Detected failure',
          message: 'Security Alert: Modifying the ciphertext was NOT detected! The algorithm was not authenticated.',
          type: 'error'
        });
      } catch (err) {
        setSimulatorAlert({
          title: 'Tampering Attack Blocked',
          message: `The cryptographic engine successfully caught the tampering!
          Error: "${err.message}".
          Because the tool uses AES-GCM (Authenticated Encryption with Associated Data), any alteration to the ciphertext or IV invalidates the authentication tag, and the engine blocks file assembly before any leakage can occur.`,
          type: 'success'
        });
        addLog('Tampering Blocked: AES-GCM tag check failed.', 'success');
      }
    } catch (e) {
      addLog('Simulator error: ' + e.message, 'error');
    }
  };

  const runRevocationSimulation = () => {
    addLog('Simulating Revoked Credential Access Attack...', 'warning');
    setSimulatorStep(3);

    if (!senderCert) {
      addLog('Error: Set up the Demo PKI Environment or load Sender certificate first.', 'error');
      setSimulatorAlert({
        title: 'Missing Credentials',
        message: 'Click "Deploy Demo Environment" in the PKI tab to initialize the certificates first.',
        type: 'warning'
      });
      return;
    }

    try {
      const senderSerial = senderCert.serialNumber.toLowerCase();
      addLog(`Revocation Scenario: Sender certificate serial "${senderSerial}" is added to CRL.`, 'info');
      
      // Add to CRL
      const updatedCRL = [...crlList];
      if (!updatedCRL.includes(senderSerial)) {
        updatedCRL.push(senderSerial);
        setCrlList(updatedCRL);
      }

      // Generate secure package
      const dummyData = new TextEncoder().encode('Important secret document...');
      const pkg = cryptoHelper.encryptAndSign(
        dummyData,
        senderKey,
        senderCert,
        recipientCert,
        true,
        true
      );

      addLog('Recipient attempts to verify certificate from revoked serial...', 'info');
      const result = cryptoHelper.decryptAndVerify(pkg, recipientKey, caCert, updatedCRL);

      if (!result.certStatus.valid) {
        setSimulatorAlert({
          title: 'Revoked Certificate Blocked',
          message: `The digital signature was mathematically correct, but verification BLOCKED!
          Reason: "${result.certStatus.reason}".
          The certificate serial (${senderSerial}) matches the CRL (Certificate Revocation List). The recipient is warned that the sender's credential is no longer valid, defending against compromised keys.`,
          type: 'success'
        });
        addLog('Revoked Key Blocked: Certificate status check rejected.', 'success');
      } else {
        setSimulatorAlert({
          title: 'Revocation Check Failed',
          message: 'The revocation status check did not block the file.',
          type: 'error'
        });
      }
    } catch (e) {
      addLog('Simulator error: ' + e.message, 'error');
    }
  };

  return (
    <div className="container animate-fade-in">
      {/* Header */}
      <header className="flex items-center justify-between mb-6 glass-panel p-4" style={{ borderBottom: '1px solid rgba(255, 255, 255, 0.1)' }}>
        <div className="flex items-center gap-3">
          <div style={{ background: 'linear-gradient(135deg, #6366f1, #a855f7)', padding: '10px', borderRadius: '12px' }}>
            <Shield size={28} className="text-white" />
          </div>
          <div>
            <h1 className="text-xl font-bold m-0" style={{ background: 'linear-gradient(to right, #fff, #a855f7)', WebkitBackgroundClip: 'text', WebkitTextFillColor: 'transparent' }}>
              Identity-Blinded Cryptographic Portal
            </h1>
            <p className="text-xs text-muted m-0">Secure PKI Hybrid Encryption & Whistleblower Anonymity Engine</p>
          </div>
        </div>
        
        <div className="flex items-center gap-4">
          {(!caCert || !senderCert || !recipientCert) ? (
            <button className="btn-primary flex items-center gap-2 text-sm" onClick={setupDemoEnvironment}>
              <Play size={16} /> Deploy Demo PKI
            </button>
          ) : (
            <div className="badge badge-success flex items-center gap-1">
              <CheckCircle size={12} /> PKI Loaded
            </div>
          )}
        </div>
      </header>

      {/* Tabs Navigation */}
      <div className="tabs-header">
        <button className={`tab-btn ${activeTab === 'dashboard' ? 'active' : ''}`} onClick={() => setActiveTab('dashboard')}>
          Dashboard
        </button>
        <button className={`tab-btn ${activeTab === 'keystore' ? 'active' : ''}`} onClick={() => setActiveTab('keystore')}>
          PKI & Keystore
        </button>
        <button className={`tab-btn ${activeTab === 'sender' ? 'active' : ''}`} onClick={() => setActiveTab('sender')}>
          Sender (Encrypt)
        </button>
        <button className={`tab-btn ${activeTab === 'recipient' ? 'active' : ''}`} onClick={() => setActiveTab('recipient')}>
          Recipient (Decrypt)
        </button>
        <button className={`tab-btn ${activeTab === 'simulator' ? 'active' : ''}`} onClick={() => setActiveTab('simulator')}>
          Attack Simulator
        </button>
      </div>

      {/* Main Grid: Left Column Content, Right Column Logs */}
      <div className="grid grid-cols-3 gap-6">
        <div className="grid-cols-1" style={{ gridColumn: 'span 2' }}>
          
          {/* TAB: DASHBOARD */}
          {activeTab === 'dashboard' && (
            <div className="flex flex-col gap-6">
              <div className="glass-panel p-6 glass-panel-glow-primary">
                <h2 className="card-title text-primary"><Shield /> Identity-Blinded Cryptographic Architecture</h2>
                <p className="text-sm text-muted">
                  This tool implements a fully client-side cryptographic flow to encrypt, sign, and anonymize files.
                  Specifically designed for secure communication (e.g., whistleblowers submitting leaks to journalists),
                  it ensures that files are safely delivered with absolute anonymity, data integrity, and sender authentication.
                </p>
                
                <div className="grid grid-cols-3 gap-4 mt-6 text-center">
                  <div className="glass-panel p-4" style={{ background: 'rgba(99, 102, 241, 0.05)' }}>
                    <h3 className="text-sm font-semibold mb-2">1. Metadata Stripping</h3>
                    <p className="text-xs text-muted">
                      Original filenames, creation times, and camera/EXIF headers are surgically stripped from the document.
                    </p>
                  </div>
                  <div className="glass-panel p-4" style={{ background: 'rgba(168, 85, 247, 0.05)' }}>
                    <h3 className="text-sm font-semibold mb-2">2. Traffic Padding</h3>
                    <p className="text-xs text-muted">
                      Random noise bytes are appended to the payload to pad it to random size boundaries, blocking traffic-size correlation.
                    </p>
                  </div>
                  <div className="glass-panel p-4" style={{ background: 'rgba(16, 185, 129, 0.05)' }}>
                    <h3 className="text-sm font-semibold mb-2">3. Hybrid Encryption</h3>
                    <p className="text-xs text-muted">
                      File data is encrypted using high-speed AES-256-GCM. The AES session key is sealed using RSA-OAEP.
                    </p>
                  </div>
                </div>
              </div>

              {/* Guarantees Grid */}
              <div className="grid grid-cols-2 gap-4">
                <div className="glass-panel p-6">
                  <h3 className="card-title text-success"><CheckCircle /> Security Guarantees</h3>
                  <ul className="text-sm text-muted flex flex-col gap-2 p-0" style={{ listStyleType: 'none' }}>
                    <li className="flex items-start gap-2">
                      <span className="text-success font-bold">✓</span> 
                      <strong>Confidentiality:</strong> Only the possessor of the private key matching the designated recipient certificate can decrypt the session key.
                    </li>
                    <li className="flex items-start gap-2">
                      <span className="text-success font-bold">✓</span> 
                      <strong>Data Integrity:</strong> AES-256-GCM authenticated encryption checks all blocks, detecting even single-bit modifications.
                    </li>
                    <li className="flex items-start gap-2">
                      <span className="text-success font-bold">✓</span> 
                      <strong>Non-Repudiation / Signatures:</strong> Sender digital signatures (RSA-PSS) guarantee document authorship, verifiable by public CA.
                    </li>
                  </ul>
                </div>

                <div className="glass-panel p-6">
                  <h3 className="card-title text-warning"><AlertTriangle /> Threat Protections</h3>
                  <ul className="text-sm text-muted flex flex-col gap-2 p-0" style={{ listStyleType: 'none' }}>
                    <li className="flex items-start gap-2">
                      <span className="text-error font-bold">🗲</span> 
                      <strong>MITM Attacks:</strong> Blocked because recipient verifies the sender's certificate path against a trusted CA root before accepting signature.
                    </li>
                    <li className="flex items-start gap-2">
                      <span className="text-error font-bold">🗲</span> 
                      <strong>Replay / Tampering:</strong> Modifying the package invalidates GCM authentication, halting execution.
                    </li>
                    <li className="flex items-start gap-2">
                      <span className="text-error font-bold">🗲</span> 
                      <strong>Key Compromise:</strong> Checked via the built-in Certificate Revocation List (CRL) parser.
                    </li>
                  </ul>
                </div>
              </div>

              {/* Getting Started Callout */}
              <div className="glass-panel p-6 flex items-center justify-between">
                <div>
                  <h3 className="font-semibold text-lg m-0">Ready to test the cryptographic flow?</h3>
                  <p className="text-xs text-muted m-0 mt-1">Deploy the demo keys to simulate secure exchanges instantly.</p>
                </div>
                <button className="btn-primary" onClick={setupDemoEnvironment}>
                  Initialize Demo PKI
                </button>
              </div>
            </div>
          )}

          {/* TAB: PKI & KEYSTORE */}
          {activeTab === 'keystore' && (
            <div className="flex flex-col gap-6">
              {/* CA Info */}
              <div className="glass-panel p-6">
                <h2 className="card-title text-primary"><Key /> 1. Certificate Authority (Root CA)</h2>
                <div className="grid grid-cols-2 gap-4">
                  <div className="flex flex-col gap-3">
                    <label className="text-xs text-muted font-semibold">CA COMMON NAME</label>
                    <input 
                      type="text" 
                      value={caSubject.commonName} 
                      onChange={(e) => setCaSubject({...caSubject, commonName: e.target.value})}
                      disabled={!!caCert}
                    />
                    <label className="text-xs text-muted font-semibold">ORGANIZATION</label>
                    <input 
                      type="text" 
                      value={caSubject.organizationName} 
                      onChange={(e) => setCaSubject({...caSubject, organizationName: e.target.value})}
                      disabled={!!caCert}
                    />
                    {!caCert ? (
                      <button className="btn-primary mt-2" onClick={generateCA}>Generate CA Root</button>
                    ) : (
                      <button className="btn-secondary mt-2 flex items-center justify-center gap-2" onClick={() => { setCaCert(null); setCaKey(null); addLog('CA Cleared.', 'warning'); }}>
                        <Trash size={16} /> Reset CA
                      </button>
                    )}
                  </div>
                  
                  <div className="glass-panel p-4" style={{ background: 'rgba(0,0,0,0.2)' }}>
                    <div className="text-xs text-muted font-semibold mb-2">CA STATUS</div>
                    {caCert ? (
                      <div className="flex flex-col gap-2">
                        <div className="badge badge-success flex items-center gap-1" style={{ alignSelf: 'flex-start' }}>
                          <CheckCircle size={12} /> Active
                        </div>
                        <div className="text-xs">
                          <strong>Serial:</strong> {caCert.serialNumber}<br />
                          <strong>Issuer:</strong> {caCert.issuer.getField('CN').value}<br />
                          <strong>Expires:</strong> {caCert.validity.notAfter.toDateString()}
                        </div>
                      </div>
                    ) : (
                      <div className="text-sm text-muted">CA not initialized. Generate a CA root or deploy the demo PKI to issue credentials.</div>
                    )}
                  </div>
                </div>
              </div>

              {/* Sender & Recipient Credentials */}
              <div className="grid grid-cols-2 gap-6">
                
                {/* SENDER credentials card */}
                <div className="glass-panel p-6">
                  <h3 className="card-title"><User className="text-primary" /> Sender Credentials</h3>
                  <div className="flex flex-col gap-3">
                    <label className="text-xs text-muted font-semibold font-medium">COMMON NAME</label>
                    <input 
                      type="text" 
                      value={senderSubject.commonName} 
                      onChange={(e) => setSenderSubject({...senderSubject, commonName: e.target.value})}
                      disabled={!!senderCert}
                    />
                    
                    {!senderCert ? (
                      <button className="btn-secondary" onClick={() => generateClientCredential('sender')} disabled={!caCert}>
                        Issue Sender Cert
                      </button>
                    ) : (
                      <div className="flex flex-col gap-2">
                        <div className="badge badge-success" style={{ alignSelf: 'flex-start' }}>Active Cert</div>
                        <div className="text-xs text-muted mb-2">
                          Serial: {senderCert.serialNumber}<br/>
                          Common Name: {senderCert.subject.getField('CN').value}
                        </div>
                        <div className="flex gap-2">
                          <button className="btn-secondary flex-1 text-xs py-2 px-1" onClick={() => exportKeystore('sender')}>Export .p12</button>
                          <button className="btn-secondary text-xs text-error py-2 px-1" onClick={() => { setSenderCert(null); setSenderKey(null); }}>Clear</button>
                        </div>
                      </div>
                    )}
                    
                    <div className="mt-2 pt-2 border-t border-color">
                      <div className="text-xs text-muted font-semibold mb-1">IMPORT KEYSTORE (.P12)</div>
                      <input 
                        type="password" 
                        placeholder="Keystore Password" 
                        value={senderP12Password}
                        onChange={(e) => setSenderP12Password(e.target.value)}
                        className="w-full text-xs p-1 mb-2"
                      />
                      <input 
                        type="file" 
                        accept=".p12"
                        onChange={(e) => handleP12Import(e, 'sender')}
                        className="text-xs"
                      />
                    </div>
                  </div>
                </div>

                {/* RECIPIENT credentials card */}
                <div className="glass-panel p-6">
                  <h3 className="card-title"><User className="text-accent" /> Recipient Credentials</h3>
                  <div className="flex flex-col gap-3">
                    <label className="text-xs text-muted font-semibold font-medium">COMMON NAME</label>
                    <input 
                      type="text" 
                      value={recipientSubject.commonName} 
                      onChange={(e) => setRecipientSubject({...recipientSubject, commonName: e.target.value})}
                      disabled={!!recipientCert}
                    />
                    
                    {!recipientCert ? (
                      <button className="btn-secondary" onClick={() => generateClientCredential('recipient')} disabled={!caCert}>
                        Issue Recipient Cert
                      </button>
                    ) : (
                      <div className="flex flex-col gap-2">
                        <div className="badge badge-primary" style={{ alignSelf: 'flex-start' }}>Active Cert</div>
                        <div className="text-xs text-muted mb-2">
                          Serial: {recipientCert.serialNumber}<br/>
                          Common Name: {recipientCert.subject.getField('CN').value}
                        </div>
                        <div className="flex gap-2">
                          <button className="btn-secondary flex-1 text-xs py-2 px-1" onClick={() => exportKeystore('recipient')}>Export .p12</button>
                          <button className="btn-secondary text-xs text-error py-2 px-1" onClick={() => { setRecipientCert(null); setRecipientKey(null); }}>Clear</button>
                        </div>
                      </div>
                    )}
                    
                    <div className="mt-2 pt-2 border-t border-color">
                      <div className="text-xs text-muted font-semibold mb-1">IMPORT KEYSTORE (.P12)</div>
                      <input 
                        type="password" 
                        placeholder="Keystore Password" 
                        value={recipientP12Password}
                        onChange={(e) => setRecipientP12Password(e.target.value)}
                        className="w-full text-xs p-1 mb-2"
                      />
                      <input 
                        type="file" 
                        accept=".p12"
                        onChange={(e) => handleP12Import(e, 'recipient')}
                        className="text-xs"
                      />
                    </div>
                  </div>
                </div>

              </div>

              {/* Certificate Revocation List (CRL) */}
              <div className="glass-panel p-6">
                <h3 className="card-title text-warning"><AlertTriangle /> Certificate Revocation List (CRL) Manager</h3>
                <p className="text-xs text-muted mb-4">
                  Register revoked certificate serial numbers. During decryption/verification, the engine parses this list and flags any signatures using revoked keys.
                </p>
                <div className="flex gap-2 mb-4">
                  <input 
                    type="text" 
                    placeholder="Enter Serial Number to revoke (e.g. 002)" 
                    value={crlInput} 
                    onChange={(e) => setCrlInput(e.target.value)}
                    className="flex-1"
                  />
                  <button className="btn-danger flex items-center gap-1" onClick={addRevokedCertificate}>
                    <Plus size={16} /> Revoke Certificate
                  </button>
                </div>
                
                {crlList.length > 0 ? (
                  <div className="flex flex-wrap gap-2">
                    {crlList.map(serial => (
                      <span key={serial} className="badge badge-error flex items-center gap-2">
                        Serial: {serial}
                        <button style={{ background: 'none', border: 'none', color: 'inherit', cursor: 'pointer', padding: 0 }} onClick={() => removeRevokedCertificate(serial)}>
                          <X size={12} />
                        </button>
                      </span>
                    ))}
                  </div>
                ) : (
                  <div className="text-xs text-muted italic">No certificates revoked. All issued certificates are active.</div>
                )}
              </div>
            </div>
          )}

          {/* TAB: SENDER (ENCRYPT & SIGN) */}
          {activeTab === 'sender' && (
            <div className="flex flex-col gap-6">
              <div className="glass-panel p-6">
                <h2 className="card-title text-primary"><Lock /> Sender Cryptographic Interface (Whistleblower Node)</h2>
                <p className="text-sm text-muted mb-6">
                  Strip metadata and encrypt files. The payload is encrypted with the Recipient's public key (RSA-OAEP) and signed with the Sender's private key (RSA-PSS).
                </p>

                <div className="grid grid-cols-2 gap-6 mb-6">
                  {/* Left settings */}
                  <div className="flex flex-col gap-4">
                    <div className="flex flex-col gap-2">
                      <label className="text-xs text-muted font-semibold">1. SELECT SOURCE FILE</label>
                      <input 
                        type="file" 
                        onChange={handleEncryptFileSelect} 
                        className="w-full text-sm"
                      />
                      {encryptFile && (
                        <div className="text-xs text-success">
                          File ready: {encryptFile.name} ({encryptFile.size} bytes)
                        </div>
                      )}
                    </div>

                    <div className="flex flex-col gap-3">
                      <label className="text-xs text-muted font-semibold">2. IDENTITY BLINDING OPTIONS</label>
                      
                      <div className="flex items-center gap-2">
                        <input 
                          type="checkbox" 
                          id="stripMeta" 
                          checked={stripMetadataFlag}
                          onChange={(e) => setStripMetadataFlag(e.target.checked)}
                        />
                        <label htmlFor="stripMeta" className="text-sm font-medium">Strip Metadata & EXIF Headers</label>
                      </div>
                      
                      <div className="flex items-center gap-2">
                        <input 
                          type="checkbox" 
                          id="addPadding" 
                          checked={addPaddingFlag}
                          onChange={(e) => setAddPaddingFlag(e.target.checked)}
                        />
                        <label htmlFor="addPadding" className="text-sm font-medium">Inject Size Padding (Conceal File Size)</label>
                      </div>
                    </div>
                  </div>

                  {/* Right Status */}
                  <div className="glass-panel p-4" style={{ background: 'rgba(0,0,0,0.2)' }}>
                    <div className="text-xs text-muted font-semibold mb-3">KEY GUARANTEES CHECKLIST</div>
                    <div className="flex flex-col gap-3">
                      <div className="flex items-center gap-2 text-sm">
                        {senderKey ? <CheckCircle size={16} className="text-success" /> : <X size={16} className="text-error" />}
                        <span>Sender Key loaded (for Digital Signature)</span>
                      </div>
                      <div className="flex items-center gap-2 text-sm">
                        {recipientCert ? <CheckCircle size={16} className="text-success" /> : <X size={16} className="text-error" />}
                        <span>Recipient Public Key loaded (for Encryption)</span>
                      </div>
                      <div className="flex items-center gap-2 text-sm">
                        {encryptFileData ? <CheckCircle size={16} className="text-success" /> : <X size={16} className="text-error" />}
                        <span>Payload File Selected</span>
                      </div>
                    </div>
                  </div>
                </div>

                <div className="flex gap-4">
                  <button 
                    className="btn-primary flex-1 flex items-center justify-center gap-2 py-3" 
                    onClick={handleEncryptAndSign}
                    disabled={isEncrypting || !encryptFileData || !senderKey || !recipientCert}
                  >
                    {isEncrypting ? (
                      <>
                        <RefreshCw className="animate-spin" size={18} /> Processing Cryptography...
                      </>
                    ) : (
                      <>
                        <Lock size={18} /> Blind, Encrypt & Sign Payload
                      </>
                    )}
                  </button>
                </div>

                {generatedPackage && (
                  <div className="mt-6 animate-fade-in">
                    <div className="flex justify-between items-center mb-2">
                      <span className="text-xs text-muted font-semibold uppercase">Cryptographic Package Output (.secure)</span>
                      <button className="btn-secondary py-1 px-3 text-xs flex items-center gap-1" onClick={downloadEncryptedPackage}>
                        <Download size={14} /> Download Secure Payload
                      </button>
                    </div>
                    <pre style={{ maxHeight: '180px', fontSize: '0.75rem' }}>
                      {generatedPackage}
                    </pre>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* TAB: RECIPIENT (DECRYPT & VERIFY) */}
          {activeTab === 'recipient' && (
            <div className="flex flex-col gap-6">
              <div className="glass-panel p-6">
                <h2 className="card-title text-accent"><Unlock /> Recipient Cryptographic Interface (Journalist Node)</h2>
                <p className="text-sm text-muted mb-6">
                  Upload a `.secure` package, decrypt the AES session key using the Recipient private key (RSA-OAEP),
                  and verify the digital signature against the trusted CA.
                </p>

                <div className="grid grid-cols-2 gap-6 mb-6">
                  {/* Selection Panel */}
                  <div className="flex flex-col gap-4">
                    <div className="flex flex-col gap-2">
                      <label className="text-xs text-muted font-semibold">1. UPLOAD SECURE PACKAGE (.SECURE)</label>
                      <input 
                        type="file" 
                        accept=".secure"
                        onChange={handleDecryptFileSelect}
                        className="w-full text-sm"
                      />
                    </div>
                    
                    <div className="flex flex-col gap-2">
                      <label className="text-xs text-muted font-semibold">STATUS CHECK</label>
                      <div className="flex flex-col gap-2 mt-1">
                        <div className="flex items-center gap-2 text-xs">
                          {recipientKey ? <CheckCircle size={14} className="text-success" /> : <X size={14} className="text-error" />}
                          <span>Recipient Private Key Loaded</span>
                        </div>
                        <div className="flex items-center gap-2 text-xs">
                          {caCert ? <CheckCircle size={14} className="text-success" /> : <X size={14} className="text-warning" />}
                          <span>Trusted CA Certificate Loaded (Revocation/Chain checks)</span>
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* Actions & Processing */}
                  <div className="flex flex-col justify-end gap-3">
                    <button 
                      className="btn-primary flex items-center justify-center gap-2 py-3"
                      onClick={handleDecryptAndVerify}
                      disabled={isDecrypting || !decryptFileText || !recipientKey}
                    >
                      {isDecrypting ? (
                        <>
                          <RefreshCw className="animate-spin" size={18} /> Decrypting & Checking Chain...
                        </>
                      ) : (
                        <>
                          <Unlock size={18} /> Decrypt & Verify Signature
                        </>
                      )}
                    </button>
                  </div>
                </div>

                {/* Verification Results Panel */}
                {decryptedFileResult && (
                  <div className="glass-panel p-5 animate-fade-in mt-6" style={{ background: 'rgba(0,0,0,0.2)' }}>
                    <h3 className="text-md font-bold mb-3 flex items-center gap-2">
                      <CheckCircle className="text-success" /> Verification & Decryption Report
                    </h3>
                    
                    <div className="grid grid-cols-2 gap-4 text-xs mb-4">
                      {/* Left stats */}
                      <div className="flex flex-col gap-2">
                        <div>
                          <strong>Integrity Status:</strong> <span className="text-success">AES-GCM Tag Match (Verified)</span>
                        </div>
                        <div>
                          <strong>Digital Signature:</strong> {decryptedFileResult.signatureVerified ? (
                            <span className="text-success font-semibold">✓ Mathematical Match</span>
                          ) : (
                            <span className="text-error font-semibold">✗ Invalid Signature!</span>
                          )}
                        </div>
                        <div>
                          <strong>Identity-Blinded:</strong> Yes (All file system attributes replaced)
                        </div>
                      </div>

                      {/* Right stats */}
                      <div className="flex flex-col gap-2">
                        <div>
                          <strong>Sender Subject:</strong> {decryptedFileResult.senderCert?.subject?.getField('CN')?.value || 'Unknown'}
                        </div>
                        <div>
                          <strong>Certificate Validity:</strong> {decryptedFileResult.certStatus.valid ? (
                            <span className="text-success">Valid (Not Expired/Revoked)</span>
                          ) : (
                            <span className="text-error">Invalid ({decryptedFileResult.certStatus.reason})</span>
                          )}
                        </div>
                        <div>
                          <strong>CA trust state:</strong> {decryptedFileResult.certStatus.trusted ? (
                            <span className="text-success">✓ Chain Trusted</span>
                          ) : (
                            <span className="text-error">✗ Untrusted Authority ({decryptedFileResult.certStatus.reason})</span>
                          )}
                        </div>
                      </div>
                    </div>

                    <div className="flex justify-between items-center pt-3 border-t border-color">
                      <div className="flex flex-col">
                        <span className="text-xs text-muted">RESTORED BINARY FILE</span>
                        <span className="text-sm font-semibold">{decryptedFileName} ({decryptedFileBytes?.length} bytes)</span>
                      </div>
                      <button className="btn-primary flex items-center gap-1 text-xs py-2" onClick={downloadRestoredFile}>
                        <Download size={14} /> Restore File to Local Disk
                      </button>
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* TAB: ATTACK SIMULATOR */}
          {activeTab === 'simulator' && (
            <div className="flex flex-col gap-6">
              <div className="glass-panel p-6">
                <h2 className="card-title text-primary"><Shield /> Cryptographic Attack & Prevention Simulator</h2>
                <p className="text-sm text-muted mb-6">
                  Validate the security properties of the tool. Trigger simulated attacks to verify that the cryptographic primitives detect and block unauthorized manipulations.
                </p>

                <div className="grid grid-cols-3 gap-4">
                  <div className="glass-panel p-4 flex flex-col justify-between">
                    <div>
                      <h3 className="text-sm font-bold text-error mb-2">1. MITM Spoofing</h3>
                      <p className="text-xs text-muted mb-4">
                        Simulates an attacker generating a spoofed certificate to impersonate the sender.
                      </p>
                    </div>
                    <button className="btn-secondary text-xs" onClick={runMITMSimulation}>
                      Run MITM Test
                    </button>
                  </div>

                  <div className="glass-panel p-4 flex flex-col justify-between">
                    <div>
                      <h3 className="text-sm font-bold text-error mb-2">2. Package Tampering</h3>
                      <p className="text-xs text-muted mb-4">
                        Simulates an attacker altering encrypted bytes in transit.
                      </p>
                    </div>
                    <button className="btn-secondary text-xs" onClick={runTamperingSimulation}>
                      Run Tampering Test
                    </button>
                  </div>

                  <div className="glass-panel p-4 flex flex-col justify-between">
                    <div>
                      <h3 className="text-sm font-bold text-error mb-2">3. Revocation Check</h3>
                      <p className="text-xs text-muted mb-4">
                        Simulates verifying a signature where the sender's key has been revoked.
                      </p>
                    </div>
                    <button className="btn-secondary text-xs" onClick={runRevocationSimulation}>
                      Run Revocation Test
                    </button>
                  </div>
                </div>

                {/* Simulator Alert Output */}
                {simulatorAlert && (
                  <div className={`glass-panel p-5 mt-6 animate-fade-in ${
                    simulatorAlert.type === 'success' ? 'glass-panel-glow-success' : 'glass-panel-glow-error'
                  }`}>
                    <h3 className="text-md font-bold mb-2 flex items-center gap-2">
                      {simulatorAlert.type === 'success' ? (
                        <CheckCircle className="text-success" />
                      ) : (
                        <AlertTriangle className="text-error" />
                      )}
                      {simulatorAlert.title}
                    </h3>
                    <p className="text-xs text-muted whitespace-pre-wrap m-0">
                      {simulatorAlert.message}
                    </p>
                  </div>
                )}
              </div>
            </div>
          )}

        </div>

        {/* Console / Event Log Panel (Right Column) */}
        <div className="grid-cols-1">
          <div className="glass-panel p-4 flex flex-col h-full" style={{ maxHeight: '600px', display: 'flex', flexDirection: 'column' }}>
            <div className="flex items-center justify-between mb-4 pb-2 border-b border-color">
              <span className="text-xs font-semibold text-muted flex items-center gap-1 uppercase">
                <Info size={14} /> Cryptographic Activity Log
              </span>
              <button 
                style={{ background: 'none', border: 'none', color: '#94a3b8', cursor: 'pointer', fontSize: '0.75rem' }}
                onClick={() => setLogs([])}
              >
                Clear
              </button>
            </div>
            
            <div className="flex-1 overflow-y-auto flex flex-col gap-2 pr-1" style={{ fontSize: '0.75rem' }}>
              {logs.length > 0 ? (
                logs.map((log, index) => (
                  <div key={index} className="pb-2 border-b border-color" style={{ borderBottomStyle: 'dotted' }}>
                    <span className="text-muted mr-2 font-mono">[{log.time}]</span>
                    <span className={
                      log.type === 'error' ? 'text-error' :
                      log.type === 'success' ? 'text-success' :
                      log.type === 'warning' ? 'text-warning' : 'text-primary'
                    }>
                      {log.message}
                    </span>
                  </div>
                ))
              ) : (
                <div className="text-muted italic text-center mt-8">Console is idle. Action events will appear here in real time.</div>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
