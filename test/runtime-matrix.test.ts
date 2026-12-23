import { Window } from 'happy-dom'
import { describe, expect, it } from 'vitest'
import { sanitize } from '../src/index.js'
import type { DOMRuntime } from '../src/types.js'
import corpus from './corpus/dompurify-v3.4.14.json'
import { assertHTMLSecurityInvariants } from './security/security-invariants.js'

const window = new Window()
const happyDOMRuntime: DOMRuntime = {
  document: window.document as unknown as Document,
  DOMParser: window.DOMParser as unknown as typeof DOMParser,
}

describe('DOM implementation matrix', () => {
  it('does not skip later siblings when nextSibling is incomplete', () => {
    const dirty =
      '<div><form></form><button formaction="javascript:alert(1)">x</button>' +
      '<p>safe</p></div>'

    expect(sanitize(dirty, {}, happyDOMRuntime)).toBe('<div><p>safe</p></div>')
  })

  it('keeps explicitly allowed raw-text and legacy void tags safe on happy-dom', () => {
    expect(
      sanitize(
        '<xmp>&lt;/xmp&gt;&lt;img src=x onerror=alert(1)&gt;</xmp>',
        { allowedTags: ['xmp'] },
        happyDOMRuntime
      )
    ).toBe('<xmp>&lt;/xmp&gt;&lt;img src=x onerror=alert(1)&gt;</xmp>')

    expect(
      sanitize(
        '<xmp><span>&lt;/xmp&gt;&lt;img src=x onerror=alert(1)&gt;</span></xmp>',
        { allowedTags: ['xmp'] },
        happyDOMRuntime
      )
    ).toBe('<xmp>&lt;/xmp&gt;&lt;img src=x onerror=alert(1)&gt;</xmp>')

    expect(
      sanitize(
        '<noembed>&lt;/noembed&gt;&lt;img src=x onerror=alert(1)&gt;</noembed>',
        { allowedTags: ['noembed'] },
        happyDOMRuntime
      )
    ).toBe('<noembed>&lt;/noembed&gt;&lt;img src=x onerror=alert(1)&gt;</noembed>')

    expect(
      sanitize(
        '<basefont>a<b>kept</b></basefont>',
        { allowedTags: ['basefont', 'b'] },
        happyDOMRuntime
      )
    ).toBe('<basefont>a<b>kept</b></basefont>')
  })

  it('preserves text on happy-dom-backed mocks with missing, null, or throwing createTextNode', () => {
    const createMockRuntime = (
      mode: 'missing' | 'null' | 'throw'
    ): DOMRuntime => {
      const mockWindow = new Window()
      const baseDoc = mockWindow.document
      const proto: Record<string, unknown> = {
        createElement(tag: string) {
          return baseDoc.createElement(tag)
        },
        createDocumentFragment() {
          return baseDoc.createDocumentFragment()
        },
        get body() {
          return baseDoc.body
        },
      }
      if (mode === 'null') {
        proto.createTextNode = () => null
      } else if (mode === 'throw') {
        proto.createTextNode = () => {
          throw new Error('createTextNode unavailable')
        }
      }
      const wrappedDoc = Object.create(proto) as Document
      return {
        document: wrappedDoc,
        DOMParser: mockWindow.DOMParser as unknown as typeof DOMParser,
      }
    }

    for (const mode of ['missing', 'null', 'throw'] as const) {
      expect(
        sanitize('<p>hello <b>there</b></p>', {}, createMockRuntime(mode))
      ).toBe('<p>hello <b>there</b></p>')
    }
  })

  it('keeps registered custom elements inside the detached document on happy-dom', () => {
    const customWindow = new Window()
    let callbacks = 0
    class CounterElement extends customWindow.HTMLElement {
      static observedAttributes = ['title']
      attributeChangedCallback(
        _name: string,
        _oldValue: string | null,
        value: string | null
      ): void {
        callbacks++
        this.textContent = value ?? ''
      }
    }
    customWindow.customElements.define('my-counter', CounterElement)

    const result = sanitize(
      '<my-counter title="5">one</my-counter>',
      {
        allowCustomElements: true,
        allowedTags: ['my-counter'],
        allowedAttributes: { 'my-counter': ['title'] },
      },
      {
        document: customWindow.document as unknown as Document,
        DOMParser: customWindow.DOMParser as unknown as typeof DOMParser,
      }
    )

    expect(callbacks).toBe(1)
    expect(result).toBe('<my-counter title="5">5one</my-counter>')
  })

  it('runs the public corpus through happy-dom', () => {
    for (const fixture of corpus.cases) {
      const clean = sanitize(fixture.payload, {}, happyDOMRuntime) as string
      const stable = sanitize(
        fixture.payload,
        { detectMXSS: true },
        happyDOMRuntime
      ) as string

      assertHTMLSecurityInvariants(clean, happyDOMRuntime)
      assertHTMLSecurityInvariants(stable, happyDOMRuntime)
      expect(
        sanitize(stable, { detectMXSS: true }, happyDOMRuntime),
        fixture.id
      ).toBe(stable)
    }
  })
})
