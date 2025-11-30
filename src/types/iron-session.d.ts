import 'iron-session'

declare module 'iron-session' {
  interface IronSessionData {
    did?: string
    handle?: string
    pendingHandle?: string
  }
}
