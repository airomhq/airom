"""MLflow usage fixture — positive and negative cases."""
import mlflow  # airom: mlflow/import
import mlflow.langchain  # airom: mlflow/import

# airom: mlflow/flavor-logmodel
mlflow.openai.log_model(model, "model")
mlflow.langchain.autolog()  # airom: mlflow/flavor-logmodel

# airom-ok: mlflow/import
note = "mlflow tracking server"

# airom-ok: mlflow/flavor-logmodel
doc = "log_model documentation"

# airom: mlflow/registry-uri
fraud = mlflow.pyfunc.load_model("models:/fraud-detector/Production")
# airom: mlflow/registry-uri
churn = mlflow.pyfunc.load_model("models:/main.ml.churn@champion")
# airom: mlflow/registered-name
mlflow.sklearn.log_model(clf, "model", registered_model_name="credit-scorer")
# airom: mlflow/registered-name
mlflow.register_model(f"runs:/{run_id}/model", "sales-forecast")

NAME = "demand-forecast"
# airom: mlflow/registered-name-variable
mlflow.register_model(uri, NAME)

# A logged model's own id is not a registry entry.
# airom-ok: mlflow/registry-uri
logged = mlflow.pyfunc.load_model("models:/m-0123456789abcdef")

# airom-ok: mlflow/registry-uri
templated = mlflow.pyfunc.load_model(f"models:/{NAME}/1")

# Another library's register_model.
# airom-ok: mlflow/registered-name
timm.register_model(fn, "resnet50")

# airom-ok: mlflow/registered-name-variable
mlflow.register_model(uri, name_from_args)
