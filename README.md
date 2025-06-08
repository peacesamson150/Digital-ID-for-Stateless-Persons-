# 🆔 Digital ID for Stateless Persons

A decentralized identity solution built on Stacks blockchain to provide verifiable digital identities for undocumented individuals and stateless persons.

## 🌟 Features

- **🔐 Self-Sovereign Identity**: Individuals control their own digital identity
- **✅ Multi-Level Verification**: Progressive verification system with authorized verifiers
- **📄 Document Management**: Secure storage of identity documents via cryptographic hashes
- **🔑 Access Control**: Granular permission system for data sharing
- **🏛️ Institutional Support**: Authorized verifiers (NGOs, governments, organizations)
- **🛡️ Privacy-First**: Biometric and photo data stored as hashes only

## 🚀 Quick Start

### Prerequisites
- Clarinet CLI installed
- Stacks wallet for testing

### Installation

```bash
clarinet new digital-id-project
cd digital-id-project
```

Copy the contract code to `contracts/digital-id.clar`

### Testing

```bash
clarinet console
```

## 📖 Usage

### Creating a Digital Identity

```clarity
(contract-call? .digital-id create-identity 
  "John Doe" 
  "1990-01-01" 
  "Unknown" 
  "biometric-hash-here" 
  "photo-hash-here")
```

### Authorizing Verifiers

Only contract owner can authorize verifiers:

```clarity
(contract-call? .digital-id authorize-verifier 
  'ST1VERIFIER... 
  "UNHCR Office" 
  (list "identity" "residence" "employment"))
```

### Verifying Identity

Authorized verifiers can verify identities:

```clarity
(contract-call? .digital-id verify-identity 
  u1 
  "identity" 
  u1000 
  "Verified through document review")
```

### Adding Documents

```clarity
(contract-call? .digital-id add-document 
  u1 
  "birth-certificate" 
  "document-hash-here" 
  u2000 
  "Issued by local authority")
```

### Granting Access

Identity owners can grant access to their data:

```clarity
(contract-call? .digital-id grant-access 
  u1 
  'ST1ACCESSOR... 
  (list "read-basic" "read-documents") 
  u1500)
```

## 🔍 Read-Only Functions

- `get-identity`: Retrieve identity information
- `get-verification`: Check verification status
- `get-document`: Access document information
- `can-access-identity`: Check access permissions
- `is-authorized-verifier`: Verify verifier status
- `get-identity-verification-level`: Get verification level

## 🏗️ Contract Architecture

### Data Structures

- **Digital Identities**: Core identity information with verification levels
- **Verifications**: Multi-verifier system with expiry dates
- **Documents**: Cryptographic hashes of identity documents
- **Permissions**: Granular access control system
- **Authorized Verifiers**: Institutional verification network

### Verification Levels

- **Level 0**: Unverified (newly created)
- **Level 1-2**: Partially verified
- **Level 3+**: Fully verified status

## 🛡️ Security Features

- **Hash-Only Storage**: Sensitive data stored as cryptographic hashes
- **Multi-Signature Verification**: Multiple verifiers increase trust
- **Time-Based Expiry**: Verifications and permissions expire
- **Owner Control**: Identity owners maintain full control
- **Authorized Network**: Only approved verifiers can validate

## 🌍 Use Cases

- **🏃‍♂️ Refugees**: Establishing identity without traditional documents
- **🏠 Stateless Persons**: Creating recognized digital identity
- **💼 Employment**: Verifiable identity for job applications
- **🏥 Healthcare**: Access to medical services with verified identity
- **🏛️ Government Services**: Interaction with official institutions
- **🎓 Education**: Enrollment in educational programs

## 🤝 Contributing

This is an MVP implementation. Contributions welcome for:
- Enhanced privacy features
- Mobile integration
- Additional verification methods
- Improved user experience
- Multi-language support

## ⚖️ License

MIT License - Built for humanitarian purposes

## 🆘 Support

For support with implementation or humanitarian use cases, please open an issue.

---

*Empowering the undocumented with blockchain-based digital identity*
