class FraudError(Exception): status=400
class ValidationError(FraudError): status=422
class NotFoundError(FraudError): status=404
class ConflictError(FraudError): status=409
