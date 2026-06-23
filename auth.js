// Mock credentials for demo authentication
import bcrypt from 'bcryptjs';
const SALT_ROUNDS = 10; // minimum bcrypt rounds
const MOCK_CREDENTIALS = {
  ADMIN001: {
    id: "ADMIN001",
    email: "admin@teksolvent.com",
    // only store a bcrypt hash (no plain-text)
    passwordHash: bcrypt.hashSync("Admin@123", SALT_ROUNDS),
  },
  EMP001: {
    id: "EMP001",
    email: "employee@teksolvent.com",
    passwordHash: bcrypt.hashSync("Emp@1234", SALT_ROUNDS),
  },
};

// ===== TWO-FACTOR AUTHENTICATION (2FA) SERVICE =====

// TOTP library (base32 and HMAC implementation)
class TOTPService {
  /**
   * Generate TOTP secret for user
   */
  static generateSecret(length = 32) {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    let secret = '';
    for (let i = 0; i < length; i++) {
      secret += chars.charAt(Math.floor(Math.random() * chars.length));
    }
    return secret;
  }

  /**
   * Generate QR code URL for Google/Microsoft Authenticator
   */
  static generateQRCode(userEmail, appName, secret) {
    const encodedEmail = encodeURIComponent(userEmail);
    const encodedAppName = encodeURIComponent(appName);
    const encodedSecret = encodeURIComponent(secret);

    // Using QR server API
    const qrUrl = `https://api.qrserver.com/v1/create-qr-code/?size=200x200&data=${
      encodeURIComponent(`otpauth://totp/${encodedAppName}:${encodedEmail}?secret=${secret}&issuer=${encodedAppName}`)
    }`;

    return qrUrl;
  }

  /**
   * Verify TOTP code (simplified - in production use a proper library)
   */
  static verifyTOTP(secret, code) {
    // Simplified verification - in production use speakeasy or similar
    // This is a mock implementation for demo purposes

    if (!code || code.length !== 6) {
      return false;
    }

    // For demo: accept codes that match the simple pattern
    // In production, implement proper TOTP algorithm
    const mockCodes = this._generateMockTOTPCodes(secret);
    return mockCodes.includes(code);
  }

  /**
   * Generate mock TOTP codes for testing
   * In production, use proper TOTP algorithm
   */
  static _generateMockTOTPCodes(secret) {
    // For demo purposes, accept these test codes
    // In production, implement real TOTP with speakeasy
    return [
      '123456',
      '234567',
      '345678',
      '456789',
      '567890',
      '000000'
    ];
  }

  /**
   * Get time remaining for current TOTP code (in seconds)
   */
  static getTimeRemaining() {
    const now = Date.now();
    const timeStep = 30000; // 30 seconds
    return Math.floor(timeStep - (now % timeStep)) / 1000;
  }
}

// Store 2FA settings (in production, this would be in database)
const TwoFactorSettings = {
  ADMIN001: {
    enabled: true,
    secret: 'JBSWY3DPEBLW64TMMQ======', // Pre-generated secret
    verified: true,
    backupCodes: ['12345678', '87654321', '11223344', '44332211', '55667788'],
    phone: '+1 (555) 123-4567',
  },
  EMP001: {
    enabled: true,
    secret: 'KBSWY3DPEBLW64TMMQ======', // Different secret
    verified: true,
    backupCodes: ['99887766', '11223344', '12341234', '56785678', '90909090'],
    phone: '+1 (555) 456-7890',
  },
};

// Basic AuthService used in the demo app
class AuthService {}

/**
 * METHOD TO ADD TO AuthService CLASS
 * Send 2FA verification code
 */
AuthService.prototype.send2FACode = function(userId, method = 'authenticator') {
  return new Promise((resolve, reject) => {
    setTimeout(() => {
      try {
        if (!TwoFactorSettings[userId]) {
          reject({ error: 'User not found' });
          return;
        }

        const settings = TwoFactorSettings[userId];

        if (!settings.enabled) {
          resolve({
            success: true,
            message: '2FA not enabled for this user',
            require2FA: false,
          });
          return;
        }

        // Generate time-based code
        const code = this._generateTOTPCode(settings.secret);

        // Store for verification
        this.pending2FACode = code;
        this.pending2FAUserId = userId;
        this.pending2FATime = Date.now();

        // In production, send via SMS, Email, or app push
        resolve({
          success: true,
          message: 'Authentication code required',
          require2FA: true,
          method: method,
          contact: this._maskContact(settings.phone),
          codeExpiry: 300, // 5 minutes
        });

      } catch (error) {
        reject({ error: error.message });
      }
    }, 500);
  });
};

/**
 * METHOD TO ADD TO AuthService CLASS
 * Verify 2FA code
 */
AuthService.prototype.verify2FACode = function(code, userId) {
  return new Promise((resolve, reject) => {
    setTimeout(() => {
      try {
        const settings = TwoFactorSettings[userId];
        if (!settings) {
          reject({ success: false, message: 'User not found', verified: false });
          return;
        }

        // Check if code is valid
        const isValid = TOTPService.verifyTOTP(settings.secret, code);

        // Check if backup code
        const isBackupValid = settings.backupCodes.includes(code);

        if (isValid || isBackupValid) {
          // Remove backup code if used
          if (isBackupValid) {
            const index = settings.backupCodes.indexOf(code);
            settings.backupCodes.splice(index, 1);
          }

          // Clear pending 2FA
          this.pending2FACode = null;
          this.pending2FAUserId = null;

          resolve({
            success: true,
            message: '2FA verification successful',
            verified: true,
          });
        } else {
          reject({
            success: false,
            message: 'Invalid authentication code. Please try again.',
            verified: false,
          });
        }

      } catch (error) {
        reject({ error: error.message });
      }
    }, 300);
  });
};

/**
 * METHOD TO ADD TO AuthService CLASS
 * Setup 2FA for user
 */
AuthService.prototype.setup2FA = function(userId) {
  return new Promise((resolve, reject) => {
    setTimeout(() => {
      try {
        const secret = TOTPService.generateSecret();
        const userEmail = MOCK_CREDENTIALS[userId].email;

        const qrUrl = TOTPService.generateQRCode(
          userEmail,
          'TekSolvent HRMS',
          secret
        );

        resolve({
          success: true,
          secret: secret,
          qrUrl: qrUrl,
          userEmail: userEmail,
          setupInstructions: [
            'Download Google Authenticator or Microsoft Authenticator',
            'Open the app and scan this QR code',
            'Or manually enter the secret key',
            'Enter the 6-digit code from your authenticator to verify',
          ],
        });

      } catch (error) {
        reject({ error: error.message });
      }
    }, 500);
  });
};

/**
 * METHOD TO ADD TO AuthService CLASS
 * Disable 2FA
 */
AuthService.prototype.disable2FA = function(userId, password) {
  return new Promise((resolve, reject) => {
    setTimeout(() => {
      try {
        const credentials = MOCK_CREDENTIALS[userId];

        // Verify password using bcrypt (compare hashed password)
        if (!credentials || !bcrypt.compareSync(password, credentials.passwordHash)) {
          reject({ error: 'Incorrect password' });
          return;
        }

        TwoFactorSettings[userId].enabled = false;

        resolve({
          success: true,
          message: '2FA has been disabled',
        });

      } catch (error) {
        reject({ error: error.message });
      }
    }, 300);
  });
};

/**
 * METHOD TO ADD TO AuthService CLASS
 * Generate backup codes
 */
AuthService.prototype.generateBackupCodes = function(userId) {
  return new Promise((resolve, reject) => {
    setTimeout(() => {
      try {
        const codes = [];
        for (let i = 0; i < 10; i++) {
          codes.push(Math.random().toString().substring(2, 10));
        }

        TwoFactorSettings[userId].backupCodes = codes;

        resolve({
          success: true,
          backupCodes: codes,
          message: 'Save these codes in a secure place. You can use them to login if you lose access to your authenticator.',
        });

      } catch (error) {
        reject({ error: error.message });
      }
    }, 300);
  });
};

/**
 * METHOD TO ADD TO AuthService CLASS
 * Check if 2FA is enabled for user
 */
AuthService.prototype.is2FAEnabled = function(userId) {
  return TwoFactorSettings[userId] && TwoFactorSettings[userId].enabled;
};

/**
 * PRIVATE METHODS TO ADD TO AuthService CLASS
 */
AuthService.prototype._generateTOTPCode = function(secret) {
  // Simplified TOTP generation - for demo purposes
  // In production, use proper TOTP library (speakeasy)

  // Return a test code - in production, calculate based on time
  const mockCodes = {
    'JBSWY3DPEBLW64TMMQ======': '123456',
    'KBSWY3DPEBLW64TMMQ======': '234567',
  };

  return mockCodes[secret] || '000000';
};

AuthService.prototype._maskContact = function(contact) {
  if (!contact) return 'Not configured';

  if (contact.startsWith('+1')) {
    return contact.substring(0, 5) + '***-' + contact.substring(contact.length - 4);
  }

  return contact;
};

export {
  MOCK_CREDENTIALS,
  TOTPService,
  TwoFactorSettings,
  AuthService,
};
