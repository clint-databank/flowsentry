export interface paths {
  '/system/health': {
    get: {
      responses: {
        200: {
          content: {
            'application/json': components['schemas']['SystemHealth']
          }
        }
      }
    }
  }
}

export interface components {
  schemas: {
    SystemHealth: {
      status: string
      checks?: Record<string, string>
    }
  }
}
