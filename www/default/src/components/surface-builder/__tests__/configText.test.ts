import { applyConfigText } from '../configText';

describe('applyConfigText', () => {
  it('says why text that does not parse cannot apply, without asking the page', () => {
    const apply = jest.fn(() => null);

    expect(applyConfigText('{ "name": ', apply)).not.toBeNull();
    expect(apply).not.toHaveBeenCalled();
  });

  it('returns the reason the page gives for a payload it refuses', () => {
    expect(applyConfigText('{}', () => 'Payload is missing an access_point')).toBe(
      'Payload is missing an access_point'
    );
  });

  it('hands the parsed payload to the page and returns null once it applies', () => {
    const apply = jest.fn(() => null);

    expect(applyConfigText('{"name":"a"}', apply)).toBeNull();
    expect(apply).toHaveBeenCalledWith({ name: 'a' });
  });
});
