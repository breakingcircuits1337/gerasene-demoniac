# Build in a trusted provisioning environment, not from a model directory.
# Pin the resulting local image ID at execution. Base tag and transitive
# dependencies are not yet fully reproducibly locked.
FROM python:3.11-slim AS fixture
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 HF_DATASETS_OFFLINE=1 HOME=/tmp HF_HOME=/tmp/hf OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 CUDA_VISIBLE_DEVICES=""
WORKDIR /opt/gd
COPY src/gerasene_demoniac/behavior_suite.py src/gerasene_demoniac/sandbox_worker.py src/gerasene_demoniac/activation.py src/gerasene_demoniac/causal_protocol.py /opt/gd/
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/python", "-I", "-B", "/opt/gd/sandbox_worker.py"]

FROM fixture AS model
USER 0:0
RUN python -m pip install --no-cache-dir --index-url https://download.pytorch.org/whl/cpu torch==2.7.1 && python -m pip install --no-cache-dir transformers==4.52.4 tokenizers==0.21.1 safetensors==0.5.3 numpy==2.2.6
USER 65532:65532
