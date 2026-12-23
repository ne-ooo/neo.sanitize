/**
 * Read a DOM property from its prototype descriptor. HTML named-property
 * access can otherwise shadow properties such as parentNode on form elements.
 */
function unavailableDOMMethod(methodName: PropertyKey): never {
  throw new TypeError(`DOM method ${String(methodName)} is not available.`)
}

interface DOMIntrinsics {
  appendChild: Function
  attributeName: Function
  attributeValue: Function
  attributes: Function
  attributesItem: Function
  attributesLength: Function
  body: Function
  childNodes: Function
  childNodesItem: Function
  childNodesLength: Function
  cloneNode: Function
  createDocumentFragment: Function
  createElement: Function
  firstChild: Function
  hasAttribute: Function
  innerHTMLGet: Function
  innerHTMLSet: Function
  insertBefore: Function
  lastChild: Function
  localName: Function
  namespaceURI: Function
  nextSibling: Function
  nodeType: Function
  nodeValue: Function | undefined
  ownerDocument: Function
  parentNode: Function
  removeAttribute: Function
  removeChild: Function
  reliableNextSibling: boolean
  setAttribute: Function
}

const APPLY = Reflect.apply
const NO_ARGUMENTS: [] = []
const DOM_INTRINSICS_CACHE = new WeakMap<object, DOMIntrinsics>()
let activeDOMIntrinsics: DOMIntrinsics | undefined

function findPrototypeFunction(
  target: object,
  property: PropertyKey,
  kind: 'get' | 'set' | 'method'
): Function | undefined {
  let prototype = Object.getPrototypeOf(target) as object | null

  while (prototype) {
    const descriptor = Object.getOwnPropertyDescriptor(prototype, property)
    const operation =
      kind === 'get'
        ? descriptor?.get
        : kind === 'set'
          ? descriptor?.set
          : descriptor?.value
    if (typeof operation === 'function') return operation
    prototype = Object.getPrototypeOf(prototype) as object | null
  }

  if (kind === 'method') {
    const own = Object.getOwnPropertyDescriptor(target, property)?.value
    if (typeof own === 'function') return own
  }

  return undefined
}

function capturePrototypeFunction(
  target: object,
  property: PropertyKey,
  kind: 'get' | 'set' | 'method'
): Function {
  const operation = findPrototypeFunction(target, property, kind)
  if (operation) return operation

  throw new TypeError(
    `DOM ${kind === 'method' ? 'method' : 'property'} ${String(property)} is not available.`
  )
}

/** Capture a DOM method without using an own-property collision. */
export function captureDOMMethod(
  target: object,
  property: PropertyKey
): Function {
  return capturePrototypeFunction(target, property, 'method')
}

function captureDOMIntrinsics(document: Document): DOMIntrinsics {
  const get = (target: object, property: PropertyKey): Function =>
    capturePrototypeFunction(target, property, 'get')
  const method = (target: object, property: PropertyKey): Function =>
    capturePrototypeFunction(target, property, 'method')

  const createElement = method(document, 'createElement')
  const element = APPLY(createElement, document, ['div']) as HTMLElement
  const appendChild = method(element, 'appendChild')
  const attributes = get(element, 'attributes')
  const childNodes = get(element, 'childNodes')
  const firstChild = get(element, 'firstChild')
  const lastChild = get(element, 'lastChild')
  const nextSibling = get(element, 'nextSibling')
  const setAttribute = method(element, 'setAttribute')
  APPLY(setAttribute, element, ['data-neo-intrinsics', 'probe'])
  const attributeMap = APPLY(
    attributes,
    element,
    NO_ARGUMENTS
  ) as NamedNodeMap
  const attributesItem = method(attributeMap, 'item')
  const probeAttribute = APPLY(attributesItem, attributeMap, [0]) as Attr | null
  if (!probeAttribute) {
    throw new TypeError('DOM attributes are not available.')
  }
  const firstProbe = APPLY(createElement, document, ['i']) as HTMLElement
  const secondProbe = APPLY(createElement, document, ['b']) as HTMLElement
  let nodeValue: Function | undefined
  const createTextNode = findPrototypeFunction(
    document,
    'createTextNode',
    'method'
  )
  if (createTextNode) {
    try {
      const probeText = APPLY(createTextNode, document, ['a']) as unknown
      if (typeof probeText === 'object' && probeText !== null) {
        const candidate = findPrototypeFunction(probeText, 'nodeValue', 'get')
        if (candidate && APPLY(candidate, probeText, NO_ARGUMENTS) === 'a') {
          nodeValue = candidate
        }
      }
    } catch {
      nodeValue = undefined
    }
  }
  APPLY(appendChild, element, [firstProbe])
  APPLY(appendChild, element, [secondProbe])
  const reliableNextSibling =
    APPLY(firstChild, element, NO_ARGUMENTS) === firstProbe &&
    APPLY(nextSibling, firstProbe, NO_ARGUMENTS) === secondProbe &&
    APPLY(lastChild, element, NO_ARGUMENTS) === secondProbe
  const childNodeList = APPLY(childNodes, element, NO_ARGUMENTS) as NodeListOf<ChildNode>

  return Object.freeze({
    appendChild,
    attributeName: get(probeAttribute, 'name'),
    attributeValue: get(probeAttribute, 'value'),
    attributes,
    attributesItem,
    attributesLength: get(attributeMap, 'length'),
    body: get(document, 'body'),
    childNodes,
    childNodesItem: method(childNodeList, 'item'),
    childNodesLength: get(childNodeList, 'length'),
    cloneNode: method(element, 'cloneNode'),
    createDocumentFragment: method(document, 'createDocumentFragment'),
    createElement,
    firstChild,
    hasAttribute: method(element, 'hasAttribute'),
    innerHTMLGet: get(element, 'innerHTML'),
    innerHTMLSet: capturePrototypeFunction(element, 'innerHTML', 'set'),
    insertBefore: method(element, 'insertBefore'),
    lastChild,
    localName: get(element, 'localName'),
    namespaceURI: get(element, 'namespaceURI'),
    nextSibling,
    nodeType: get(element, 'nodeType'),
    nodeValue,
    ownerDocument: get(element, 'ownerDocument'),
    parentNode: get(element, 'parentNode'),
    removeAttribute: method(element, 'removeAttribute'),
    removeChild: method(element, 'removeChild'),
    reliableNextSibling,
    setAttribute,
  })
}

/** Run synchronous DOM work with runtime-specific prototype operations. */
export function withDOMIntrinsics<T>(
  document: Document,
  operation: () => T
): T {
  const cacheKey = Object.getPrototypeOf(document) as object | null
  let intrinsics = DOM_INTRINSICS_CACHE.get(cacheKey ?? document)
  if (!intrinsics) {
    intrinsics = captureDOMIntrinsics(document)
    DOM_INTRINSICS_CACHE.set(cacheKey ?? document, intrinsics)
  }

  const previous = activeDOMIntrinsics
  activeDOMIntrinsics = intrinsics
  try {
    return operation()
  } finally {
    activeDOMIntrinsics = previous
  }
}

/** Whether the active runtime passed its one-time sibling traversal probe. */
export function hasReliableDOMSiblingTraversal(): boolean {
  return activeDOMIntrinsics?.reliableNextSibling === true
}

export function readDOMProperty<T>(target: object, property: PropertyKey): T {
  if (!Object.prototype.hasOwnProperty.call(target, property)) {
    return Reflect.get(target, property) as T
  }

  let prototype = Object.getPrototypeOf(target) as object | null

  while (prototype) {
    const descriptor = Object.getOwnPropertyDescriptor(prototype, property)
    if (descriptor?.get) {
      const getter = descriptor.get
      return Reflect.apply(getter, target, []) as T
    }
    prototype = Object.getPrototypeOf(prototype) as object | null
  }

  return Reflect.get(target, property) as T
}

export function callDOMMethod<T>(
  target: object,
  methodName: PropertyKey,
  args: unknown[]
): T {
  const own = Object.getOwnPropertyDescriptor(target, methodName)
  if (!own) {
    const method = Reflect.get(target, methodName) as unknown
    if (typeof method === 'function') return Reflect.apply(method, target, args) as T
    unavailableDOMMethod(methodName)
  }

  let prototype = Object.getPrototypeOf(target) as object | null

  while (prototype) {
    const descriptor = Object.getOwnPropertyDescriptor(prototype, methodName)
    if (typeof descriptor?.value === 'function') {
      return Reflect.apply(descriptor.value, target, args) as T
    }
    prototype = Object.getPrototypeOf(prototype) as object | null
  }

  if (typeof own.value === 'function') {
    return Reflect.apply(own.value, target, args) as T
  }
  unavailableDOMMethod(methodName)
}

function getIntrinsic<T>(
  getter: Function | undefined,
  target: object,
  property: PropertyKey
): T {
  return getter
    ? (APPLY(getter, target, NO_ARGUMENTS) as T)
    : readDOMProperty<T>(target, property)
}

function getColdIntrinsic<T>(
  key: keyof DOMIntrinsics,
  target: object
): T {
  return getIntrinsic(
    activeDOMIntrinsics?.[key] as Function | undefined,
    target,
    key
  )
}

function callIntrinsic<T>(
  method: Function | undefined,
  target: object,
  property: PropertyKey,
  args: unknown[]
): T {
  return method
    ? (APPLY(method, target, args) as T)
    : callDOMMethod<T>(target, property, args)
}

function callColdIntrinsic<T>(
  key: keyof DOMIntrinsics,
  target: object,
  args: unknown[]
): T {
  return callIntrinsic(
    activeDOMIntrinsics?.[key] as Function | undefined,
    target,
    key,
    args
  )
}

export function getFirstChild(node: Node): ChildNode | null {
  return getIntrinsic(activeDOMIntrinsics?.firstChild, node, 'firstChild')
}

export function getNextSibling(node: Node): ChildNode | null {
  return getIntrinsic(activeDOMIntrinsics?.nextSibling, node, 'nextSibling')
}

export function getLastChild(node: Node): ChildNode | null {
  return getColdIntrinsic('lastChild', node)
}

export function getChildNodes(node: Node): NodeListOf<ChildNode> {
  return getColdIntrinsic('childNodes', node)
}

export function copyChildNodes(nodes: NodeListOf<ChildNode>): ChildNode[] {
  const copy: ChildNode[] = []
  const length = getIntrinsic<number>(
    activeDOMIntrinsics?.childNodesLength,
    nodes,
    'length'
  )

  for (let index = 0; index < length; index++) {
    const child = callIntrinsic<ChildNode | null>(
      activeDOMIntrinsics?.childNodesItem,
      nodes,
      'item',
      [index]
    )
    if (child) copy.push(child)
  }
  return copy
}

export function getNodeType(node: Node): number {
  return getIntrinsic(activeDOMIntrinsics?.nodeType, node, 'nodeType')
}

export function getNodeValue(node: Node): string | null {
  return getIntrinsic(activeDOMIntrinsics?.nodeValue, node, 'nodeValue')
}

export function getElementLocalName(element: Element): string {
  return getIntrinsic(activeDOMIntrinsics?.localName, element, 'localName')
}

export function getElementNamespace(element: Element): string | null {
  return getColdIntrinsic('namespaceURI', element)
}

export function getOwnerDocument(node: Node): Document {
  return getColdIntrinsic('ownerDocument', node)
}

export function getDocumentBody(document: Document): HTMLBodyElement | null {
  return getColdIntrinsic('body', document)
}

export function getElementAttributes(element: Element): NamedNodeMap {
  return getIntrinsic(activeDOMIntrinsics?.attributes, element, 'attributes')
}

export function getAttributeMapLength(attributes: NamedNodeMap): number {
  return getIntrinsic(
    activeDOMIntrinsics?.attributesLength,
    attributes,
    'length'
  )
}

export function getAttributeAt(
  attributes: NamedNodeMap,
  index: number
): Attr | null {
  return callIntrinsic(activeDOMIntrinsics?.attributesItem, attributes, 'item', [
    index,
  ])
}

export function getAttributeName(attribute: Attr): string {
  return getIntrinsic(activeDOMIntrinsics?.attributeName, attribute, 'name')
}

export function getAttributeValue(attribute: Attr): string {
  return getIntrinsic(activeDOMIntrinsics?.attributeValue, attribute, 'value')
}

export function hasElementAttribute(element: Element, name: string): boolean {
  return callColdIntrinsic('hasAttribute', element, [name])
}

export function cloneDOMNode<T extends Node>(node: T, deep: boolean): T {
  return callColdIntrinsic('cloneNode', node, [deep])
}

export function appendNode(parent: Node, node: Node): Node {
  return callColdIntrinsic('appendChild', parent, [node])
}

export function createDocumentFragment(document: Document): DocumentFragment {
  return callColdIntrinsic('createDocumentFragment', document, NO_ARGUMENTS)
}

export function createElement(document: Document, name: string): HTMLElement {
  return callColdIntrinsic('createElement', document, [name])
}

export function setElementHTML(element: Element, html: string | object): void {
  const setter =
    activeDOMIntrinsics?.innerHTMLSet ??
    capturePrototypeFunction(element, 'innerHTML', 'set')
  APPLY(setter, element, [html])
}

export function getElementHTML(element: Element): string {
  return getIntrinsic(activeDOMIntrinsics?.innerHTMLGet, element, 'innerHTML')
}

export function removeElementAttribute(element: Element, name: string): void {
  callColdIntrinsic<void>('removeAttribute', element, [name])
}

export function setElementAttribute(
  element: Element,
  name: string,
  value: string
): void {
  callColdIntrinsic<void>('setAttribute', element, [name, value])
}

export function getParentNode(node: Node): ParentNode | null {
  return getColdIntrinsic('parentNode', node)
}

export function removeNode(node: Node): void {
  const parent = getParentNode(node)
  if (!parent) return
  callColdIntrinsic<Node>('removeChild', parent, [node])
}

export function insertBeforeNode(
  parent: Node,
  node: Node,
  reference: Node
): void {
  callColdIntrinsic<void>('insertBefore', parent, [node, reference])
}
