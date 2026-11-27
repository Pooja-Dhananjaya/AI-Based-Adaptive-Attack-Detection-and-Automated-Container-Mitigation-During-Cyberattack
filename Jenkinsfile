// =============================================================================
// Jenkinsfile — Project B37 Pod Migration Pipeline
//
// This pipeline WRAPS the existing migration scripts. It does NOT reimplement
// any migration logic. All heavy lifting is delegated to:
//   - scripts/migrate_pod.sh   (migration + checkpoint save/restore)
//   - microk8s kubectl          (cluster operations)
//
// NOTE: Jenkins is not currently installed in this environment.
//       This file defines the intended CI/CD integration path.
//       Current live migrations run directly from ml/attack_detector.py.
//
// Two-node cluster:
//   Safe node  (master): nmit-03-b650m-k  172.17.24.153
//   Victim node:         vgst-04           172.17.15.183
// =============================================================================

pipeline {
    agent any

    parameters {
        string(
            name: 'ATTACKED_POD',
            defaultValue: '',
            description: 'Name of the pod being migrated away from the victim node (e.g. attack-target-7d9f8b-xkq2p)'
        )
    }

    environment {
        SAFE_NODE_IP    = '172.17.24.153'
        VICTIM_NODE_IP  = '172.17.15.183'
        SAFE_NODE_NAME  = 'nmit-03-b650m-k'
        VICTIM_NODE     = 'vgst-04'
        DEPLOYMENT      = 'attack-target'
        KUBECTL         = 'microk8s kubectl'
        HEALTH_URL      = "http://${SAFE_NODE_IP}:30080/healthz"
        CHECKPOINT_DIR  = '/tmp/pod-migration-checkpoint'
        CHECKPOINT_FILE = 'web_state.json'
        STATE_JSON      = 'migration_data/migration_history/migration_state.json'
        // Credentials (if needed for future remote cluster access):
        // KUBECONFIG   = credentials('kubeconfig-b37')
    }

    stages {

        stage('Pre-flight Check') {
            steps {
                echo "=== Pre-flight Check ==="
                echo "Attacked pod: ${params.ATTACKED_POD}"
                sh '''
                    set -e
                    # Verify kubectl access
                    ${KUBECTL} cluster-info

                    # Verify both nodes are Ready
                    echo "--- Node Status ---"
                    ${KUBECTL} get nodes -o wide

                    SAFE_STATUS=$(${KUBECTL} get node ${SAFE_NODE_NAME} \
                        -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}')
                    if [ "${SAFE_STATUS}" != "True" ]; then
                        echo "ERROR: Safe node ${SAFE_NODE_NAME} is NOT Ready"
                        exit 1
                    fi
                    echo "Safe node ${SAFE_NODE_NAME}: Ready ✓"

                    # Verify attacked pod parameter is set
                    if [ -z "${ATTACKED_POD}" ]; then
                        echo "ERROR: ATTACKED_POD parameter is empty"
                        exit 1
                    fi

                    # Verify the pod exists
                    ${KUBECTL} get pod "${ATTACKED_POD}" -o wide
                    echo "Target pod ${ATTACKED_POD} found ✓"
                '''
            }
        }

        stage('Save Checkpoint') {
            steps {
                echo "=== Save Checkpoint ==="
                sh '''
                    set -e
                    mkdir -p "${CHECKPOINT_DIR}"

                    LOCAL_CHECKPOINT="${CHECKPOINT_DIR}/${CHECKPOINT_FILE}"

                    echo "Copying state file from pod ${ATTACKED_POD}..."
                    ${KUBECTL} cp "default/${ATTACKED_POD}:/app-storage/${CHECKPOINT_FILE}" \
                        "${LOCAL_CHECKPOINT}" || {
                        echo "WARN: checkpoint copy failed (pod may not have state file yet)"
                        exit 0
                    }

                    # Verify checkpoint is valid JSON
                    if [ -f "${LOCAL_CHECKPOINT}" ]; then
                        python3 -c "
import json, sys
with open('${LOCAL_CHECKPOINT}') as f:
    d = json.load(f)
print('CHECKPOINT SAVE STATUS: OK')
print('  items count   :', len(d.get('items', [])))
print('  requests_total:', d.get('requests_total', 0))
"
                    else
                        echo "CHECKPOINT SAVE STATUS: SKIPPED (no state file in pod)"
                    fi
                '''
            }
        }

        stage('Migrate Pod') {
            steps {
                echo "=== Migrate Pod ==="
                sh '''
                    set -e
                    # Delegate entirely to the existing migration script
                    bash scripts/migrate_pod.sh "${ATTACKED_POD}"
                '''
            }
        }

        stage('Verify Destination') {
            steps {
                echo "=== Verify Destination Node ==="
                sh '''
                    set -e
                    NEW_POD=$(${KUBECTL} get pod -l app=${DEPLOYMENT} \
                        --field-selector spec.nodeName=${SAFE_NODE_NAME} \
                        -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)

                    if [ -z "${NEW_POD}" ]; then
                        echo "ERROR: No pod found on safe node ${SAFE_NODE_NAME}"
                        exit 1
                    fi
                    echo "New pod on safe node: ${NEW_POD}"

                    # Verify pod is Running
                    POD_STATUS=$(${KUBECTL} get pod "${NEW_POD}" \
                        -o jsonpath='{.status.phase}')
                    echo "Pod status: ${POD_STATUS}"
                    if [ "${POD_STATUS}" != "Running" ]; then
                        echo "ERROR: New pod is not Running (phase=${POD_STATUS})"
                        exit 1
                    fi

                    # Health check via NodePort
                    echo "Checking health endpoint: ${HEALTH_URL}"
                    HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" \
                        --max-time 10 "${HEALTH_URL}" || echo "000")
                    echo "HTTP status: ${HTTP_CODE}"
                    if [ "${HTTP_CODE}" != "200" ]; then
                        echo "WARN: Health endpoint returned ${HTTP_CODE} (may not be /healthz — checking root)"
                        ROOT_CODE=$(curl -s -o /dev/null -w "%{http_code}" \
                            --max-time 10 "http://${SAFE_NODE_IP}:30080/" || echo "000")
                        echo "Root HTTP status: ${ROOT_CODE}"
                    fi
                '''
            }
        }

        stage('Update State') {
            steps {
                echo "=== Update Migration State ==="
                sh '''
                    set -e
                    # Record this Jenkins-triggered migration in the state file
                    python3 - <<'PYEOF'
import json, os, datetime

state_path = os.environ.get('STATE_JSON', 'migration_data/migration_history/migration_state.json')
pod        = os.environ.get('ATTACKED_POD', 'unknown')
build_num  = os.environ.get('BUILD_NUMBER', 'manual')

if not os.path.exists(state_path):
    print(f"State file not found at {state_path}, skipping update")
else:
    with open(state_path) as f:
        state = json.load(f)

    state['last_jenkins_build'] = build_num
    state['last_jenkins_pod']   = pod
    state['last_jenkins_time']  = datetime.datetime.utcnow().isoformat() + 'Z'

    with open(state_path, 'w') as f:
        json.dump(state, f, indent=2)

    print(f"State updated: build={build_num}, pod={pod}")
PYEOF
                '''
            }
        }

        stage('Restore Checkpoint') {
            steps {
                echo "=== Restore Checkpoint into New Pod ==="
                sh '''
                    set -e
                    LOCAL_CHECKPOINT="${CHECKPOINT_DIR}/${CHECKPOINT_FILE}"

                    if [ ! -f "${LOCAL_CHECKPOINT}" ]; then
                        echo "CHECKPOINT RESTORE STATUS: SKIPPED (no local checkpoint saved)"
                        exit 0
                    fi

                    NEW_POD=$(${KUBECTL} get pod -l app=${DEPLOYMENT} \
                        --field-selector spec.nodeName=${SAFE_NODE_NAME} \
                        -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)

                    if [ -z "${NEW_POD}" ]; then
                        echo "ERROR: Cannot restore checkpoint — no pod found on safe node"
                        exit 1
                    fi

                    echo "Restoring checkpoint to pod ${NEW_POD}..."
                    ${KUBECTL} cp "${LOCAL_CHECKPOINT}" \
                        "default/${NEW_POD}:/app-storage/${CHECKPOINT_FILE}"

                    echo "CHECKPOINT RESTORE STATUS: OK — file written to ${NEW_POD}:/app-storage/${CHECKPOINT_FILE}"
                '''
            }
        }

        stage('Health Check') {
            steps {
                echo "=== Final Health Check (with retry) ==="
                sh '''
                    RETRIES=5
                    WAIT=10
                    for i in $(seq 1 $RETRIES); do
                        echo "Attempt ${i}/${RETRIES}..."
                        HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" \
                            --max-time 10 "http://${SAFE_NODE_IP}:30080/" || echo "000")
                        if [ "${HTTP_CODE}" = "200" ]; then
                            echo "Health check PASSED (HTTP 200) ✓"
                            exit 0
                        fi
                        echo "Got HTTP ${HTTP_CODE}, retrying in ${WAIT}s..."
                        sleep ${WAIT}
                    done
                    echo "ERROR: Health check failed after ${RETRIES} attempts"
                    exit 1
                '''
            }
        }

    } // end stages

    post {
        success {
            echo 'Migration pipeline completed successfully'
            echo "Pod ${params.ATTACKED_POD} has been migrated to safe node ${env.SAFE_NODE_NAME} (${env.SAFE_NODE_IP})"
        }
        failure {
            echo 'Migration pipeline FAILED — manual intervention required'
            echo "Check: microk8s kubectl get pods -o wide"
            echo "Check: microk8s kubectl describe pod ${params.ATTACKED_POD}"
        }
        always {
            echo "Build ${env.BUILD_NUMBER} finished with status: ${currentBuild.currentResult}"
        }
    }

} // end pipeline
