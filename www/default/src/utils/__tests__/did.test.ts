import { isDid } from '../did';

describe('isDid', () => {
  it('accepts a DID with a method and a method-specific id', () => {
    expect(isDid('did:web:registry.example')).toBe(true);
    expect(isDid('did:webvh:scid:example.com:agent')).toBe(true);
    expect(isDid('did:peer:2.Ez6LSabc')).toBe(true);
  });

  it('refuses anything else', () => {
    expect(isDid('https://registry.example')).toBe(false);
    expect(isDid('did:')).toBe(false);
    expect(isDid('did:web')).toBe(false);
    expect(isDid('did:web:')).toBe(false);
    expect(isDid('did:web:registry example')).toBe(false);
    expect(isDid('did:Web:registry.example')).toBe(false);
    expect(isDid(' did:web:registry.example')).toBe(false);
  });
});
