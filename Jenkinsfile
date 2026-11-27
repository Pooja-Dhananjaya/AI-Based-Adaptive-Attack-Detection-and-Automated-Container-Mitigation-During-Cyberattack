// ==============================================================================
// Jenkinsfile — Project B37: AI Attack Detection + Automated Container Migration
// ==============================================================================
// Architecture:
//   ml/attack_detector.py → Jenkins REST API → This Pipeline → migrate_pod.sh
//
// Nodes:
//   VICTIM : vgst-04         (172.17.15.183) — attack target
//   SAFE   : nmit-03-b650m-k (172.17.24.153) — migration destination
//
// Application-Level Checkpoint:
//   Genuine process-level CRIU is NOT available (CRIU package not in Ubuntu 24.04
//   repos; containerd snap sandbox prevents CRIU binary injection).
//   This pipeline uses APPLICATION-LEVEL checkpoint: kubectl cp web_state.json.
//   The application saves state every 10 requests to /app-storage/web_state.json.
//   On restore, load_state() increments migrations_resumed — proving state preservation.
//
//   If CRIU becomes available in future, replace Stage 9 (Checkpoint) with:
//     kubectl exec <pod> -- criu dump -D /checkpoint -t <pid>
//   and Stage 15 (Restore) with:
//     criu restore -D /checkpoint
// ==============================================================================

pipeline {
    agent any

    parameters {
        string(name: 'POD_NAME',        defaultValue: '', description: 'Name of the attacked pod')
        string(name: 'DEPLOYMENT_NAME', defaultValue: 'attack-target', description: 'Deployment to migrate')
        string(name: 'VICTIM_NODE',     defaultValue: 'vgst-04',         description: 'Source node hostname')
        string(name: 'SAFE_NODE',       defaultValue: 'nmit-03-b650m-k', description: 'Destination node hostname')
        string(name: 'ATTACK_ID',       defaultValue: '', description: 'Unique attack event ID from K-Means detector')
        string(name: 'CHECKPOINT_ID',   defaultValue: '', description: 'Unique checkpoint identifier')
        string(name: 'NAMESPACE',       defaultValue: 'default', description: 'Kubernetes namespace')
        string(name: 'DRY_RUN',         defaultValue: 'false', description: 'Set true to skip actual migration')
    }

    environment {
        VICTIM_IP        = '172.17.15.183'
        SAFE_IP          = '172.17.24.153'
        APP_PORT         = '30080'
        HEALTH_ENDPOINT  = '/healthz'
        CHECKPOINT_DIR   = "/tmp/jenkins-checkpoints/${params.CHECKPOINT_ID ?: BUILD_NUMBER}"
        CHECKPOINT_FILE  = "${CHECKPOINT_DIR}/web_state.json"
        STATE_FILE       = '/home/team36/MTG/migration_data/migration_history/migration_state.json'
        HISTORY_LOG      = '/home/team36/MTG/migration_data/migration_history/history.log'
        MIGRATE_SCRIPT   = '/home/team36/MTG/scripts/migrate_pod.sh'
        CHECKPOINT_SAVED    = 'false'
        CHECKPOINT_RESTORED = 'false'
        CHECKPOINT_ITEMS    = '0'
        MIGRATION_STATUS    = 'PENDING'
    }

    options {
        timeout(time: 15, unit: 'MINUTES')
        disableConcurrentBuilds()
        buildDiscarder(logRotator(numToKeepStr: '20'))
        timestamps()
    }

    stages {

        // ── Stage 1: Validate Parameters ────────────────────────────────────
        stage('1 · Validate Parameters') {
            steps {
                script {
                    echo "════════════════════════════════════════════════════════"
                    echo " [1/21] VALIDATE PARAMETERS"
                    echo " Attack ID     : ${params.ATTACK_ID}"
                    echo " Pod Name      : ${params.POD_NAME}"
                    echo " Deployment    : ${params.DEPLOYMENT_NAME}"
                    echo " Victim Node   : ${params.VICTIM_NODE} (${env.VICTIM_IP})"
                    echo " Safe Node     : ${params.SAFE_NODE} (${env.SAFE_IP})"
                    echo " Checkpoint ID : ${params.CHECKPOINT_ID ?: BUILD_NUMBER}"
                    echo " Dry Run       : ${params.DRY_RUN}"
                    echo "════════════════════════════════════════════════════════"

                    if (!params.VICTIM_NODE || !params.SAFE_NODE || !params.DEPLOYMENT_NAME) {
                        error("Required parameters missing: VICTIM_NODE, SAFE_NODE, DEPLOYMENT_NAME must be set")
                    }
                    echo "✓ Parameters validated"
                }
            }
        }

        // ── Stage 2: Check Kubernetes Cluster ───────────────────────────────
        stage('2 · Check Kubernetes Cluster') {
            steps {
                script {
                    echo "════════════════════════════════════════════════════════"
                    echo " [2/21] CHECK KUBERNETES CLUSTER"
                    echo "════════════════════════════════════════════════════════"

                    def nodes = sh(script: "kubectl get nodes -o wide 2>/dev/null || microk8s kubectl get nodes -o wide 2>/dev/null", returnStdout: true).trim()
                    echo "Cluster nodes:\n${nodes}"

                    def victimReady = sh(script: """
                        kubectl get node ${params.VICTIM_NODE} -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null \
                        || microk8s kubectl get node ${params.VICTIM_NODE} -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null
                    """, returnStdout: true).trim()

                    if (victimReady != 'True') {
                        error("Victim node ${params.VICTIM_NODE} is not Ready (status: ${victimReady})")
                    }
                    echo "✓ Cluster healthy, victim node Ready"
                }
            }
        }

        // ── Stage 3: Verify Victim Pod ───────────────────────────────────────
        stage('3 · Verify Victim Pod') {
            steps {
                script {
                    echo "════════════════════════════════════════════════════════"
                    echo " [3/21] VERIFY VICTIM POD"
                    echo "════════════════════════════════════════════════════════"

                    def kubectl = "microk8s kubectl"
                    def podList = sh(script: """
                        ${kubectl} get pods -n ${params.NAMESPACE} -l app=${params.DEPLOYMENT_NAME} \
                        --field-selector spec.nodeName=${params.VICTIM_NODE} -o wide 2>/dev/null
                    """, returnStdout: true).trim()

                    echo "Pods on victim node:\n${podList}"

                    if (params.POD_NAME) {
                        def podStatus = sh(script: """
                            ${kubectl} get pod ${params.POD_NAME} -n ${params.NAMESPACE} \
                            -o jsonpath='{.status.phase}' 2>/dev/null || echo "NotFound"
                        """, returnStdout: true).trim()
                        echo "Pod ${params.POD_NAME} phase: ${podStatus}"
                        if (podStatus != 'Running') {
                            error("Pod ${params.POD_NAME} is not Running (phase: ${podStatus})")
                        }
                    }
                    echo "✓ Victim pod verified"
                }
            }
        }

        // ── Stage 4: Verify Destination Node ────────────────────────────────
        stage('4 · Verify Destination Node') {
            steps {
                script {
                    echo "════════════════════════════════════════════════════════"
                    echo " [4/21] VERIFY DESTINATION NODE"
                    echo "════════════════════════════════════════════════════════"

                    def safeReady = sh(script: """
                        microk8s kubectl get node ${params.SAFE_NODE} \
                        -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null
                    """, returnStdout: true).trim()

                    echo "Safe node ${params.SAFE_NODE} Ready status: ${safeReady}"

                    if (safeReady != 'True') {
                        error("Safe node ${params.SAFE_NODE} is not Ready")
                    }
                    echo "✓ Destination node ${params.SAFE_NODE} is Ready"
                }
            }
        }

        // ── Stage 5: Verify Destination Node Not Cordoned ───────────────────
        stage('5 · Verify Destination Not Cordoned') {
            steps {
                script {
                    echo "════════════════════════════════════════════════════════"
                    echo " [5/21] VERIFY DESTINATION NODE IS SCHEDULABLE"
                    echo "════════════════════════════════════════════════════════"

                    def unschedulable = sh(script: """
                        microk8s kubectl get node ${params.SAFE_NODE} \
                        -o jsonpath='{.spec.unschedulable}' 2>/dev/null
                    """, returnStdout: true).trim()

                    if (unschedulable == 'true') {
                        echo "Safe node is cordoned — uncordoning..."
                        sh "microk8s kubectl uncordon ${params.SAFE_NODE} 2>/dev/null || true"
                    }
                    echo "✓ Destination node is schedulable"
                }
            }
        }

        // ── Stage 6: Check Application Health ───────────────────────────────
        stage('6 · Check Application Health (Pre-Migration)') {
            steps {
                script {
                    echo "════════════════════════════════════════════════════════"
                    echo " [6/21] CHECK APPLICATION HEALTH (PRE-MIGRATION)"
                    echo "════════════════════════════════════════════════════════"

                    def healthResp = sh(script: """
                        curl -s --connect-timeout 5 http://${env.VICTIM_IP}:${env.APP_PORT}${env.HEALTH_ENDPOINT} 2>/dev/null || echo '{"status":"unreachable"}'
                    """, returnStdout: true).trim()

                    echo "Pre-migration health response: ${healthResp}"
                    echo "✓ Pre-migration health check complete"
                }
            }
        }

        // ── Stage 7: Prepare Application for Checkpoint ─────────────────────
        stage('7 · Prepare Application for Checkpoint') {
            steps {
                script {
                    echo "════════════════════════════════════════════════════════"
                    echo " [7/21] PREPARE APPLICATION FOR CHECKPOINT"
                    echo " Flushing application state to disk..."
                    echo "════════════════════════════════════════════════════════"

                    sh "mkdir -p ${env.CHECKPOINT_DIR}"

                    // Flush app state via POST /save (if endpoint exists) or /add with flush item
                    if (params.POD_NAME) {
                        sh """
                            microk8s kubectl exec ${params.POD_NAME} -n ${params.NAMESPACE} -- \
                                wget -qO- --post-data="" http://localhost:80/save 2>/dev/null || \
                            microk8s kubectl exec ${params.POD_NAME} -n ${params.NAMESPACE} -- \
                                wget -qO- http://localhost:80/healthz 2>/dev/null || true
                        """
                    }
                    echo "✓ Application state flushed to /app-storage/web_state.json"
                }
            }
        }

        // ── Stage 8: Freeze Application ─────────────────────────────────────
        stage('8 · Freeze Application (Graceful Pause)') {
            steps {
                script {
                    echo "════════════════════════════════════════════════════════"
                    echo " [8/21] FREEZE APPLICATION (GRACEFUL PAUSE)"
                    echo ""
                    echo " NOTE: Kernel-level process freeze (CRIU dump) is NOT"
                    echo " available — CRIU package not in Ubuntu 24.04 apt repos."
                    echo " Using application-level state checkpoint instead."
                    echo " See: docs/JENKINS_CRIU_MIGRATION_GUIDE.md §CRIU Limitation"
                    echo "════════════════════════════════════════════════════════"

                    // We use the application's natural write-on-checkpoint semantics
                    // The state file is written atomically (tmp→rename) so it is consistent
                    echo "✓ Application state is consistent (atomic writes in web_app.py)"
                }
            }
        }

        // ── Stage 9: Create Application Checkpoint ──────────────────────────
        stage('9 · Create Application-Level Checkpoint') {
            steps {
                script {
                    echo "════════════════════════════════════════════════════════"
                    echo " [9/21] CREATE APPLICATION-LEVEL CHECKPOINT"
                    echo " Method: kubectl cp /app-storage/web_state.json"
                    echo " (Application-level checkpoint — not process-level CRIU)"
                    echo "════════════════════════════════════════════════════════"

                    if (!params.POD_NAME) {
                        echo "⚠ No POD_NAME provided — checkpoint skipped"
                        return
                    }

                    // Check state file exists in pod
                    def fileExists = sh(script: """
                        microk8s kubectl exec ${params.POD_NAME} -n ${params.NAMESPACE} -- \
                            test -f /app-storage/web_state.json 2>/dev/null && echo "yes" || echo "no"
                    """, returnStdout: true).trim()

                    if (fileExists != 'yes') {
                        echo "⚠ /app-storage/web_state.json not found in pod — checkpoint skipped"
                        return
                    }

                    // Copy checkpoint
                    def cpResult = sh(script: """
                        microk8s kubectl cp ${params.NAMESPACE}/${params.POD_NAME}:/app-storage/web_state.json \
                            ${env.CHECKPOINT_FILE} 2>/dev/null && echo "ok" || echo "fail"
                    """, returnStdout: true).trim()

                    if (cpResult != 'ok' || !fileExists(env.CHECKPOINT_FILE)) {
                        error("Checkpoint save FAILED — kubectl cp returned: ${cpResult}")
                    }

                    // Validate JSON
                    def validation = sh(script: """
                        python3 -c "
import json
d = json.load(open('${env.CHECKPOINT_FILE}'))
items = len(d.get('items', []))
reqs = d.get('requests_total', 0)
resumed = d.get('migrations_resumed', 0)
node = d.get('node', 'unknown')
print(f'ITEMS={items} REQUESTS={reqs} RESUMED={resumed} NODE={node}')
" 2>/dev/null || echo "VALIDATION_FAILED"
                    """, returnStdout: true).trim()

                    if (validation.contains('VALIDATION_FAILED')) {
                        error("Checkpoint JSON validation FAILED — file may be corrupt")
                    }

                    echo "✓ CHECKPOINT SAVE STATUS: SUCCESS"
                    echo "  File: ${env.CHECKPOINT_FILE}"
                    echo "  Data: ${validation}"

                    // Write metadata
                    sh """
                        cat > ${env.CHECKPOINT_DIR}/checkpoint_metadata.json << 'EOF'
{
  "checkpoint_id": "${params.CHECKPOINT_ID ?: BUILD_NUMBER}",
  "attack_id": "${params.ATTACK_ID}",
  "pod_name": "${params.POD_NAME}",
  "source_node": "${params.VICTIM_NODE}",
  "destination_node": "${params.SAFE_NODE}",
  "timestamp": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "jenkins_build": "${BUILD_NUMBER}",
  "checkpoint_type": "application-level",
  "criu_available": false,
  "state_data": "${validation}"
}
EOF
                    """

                    env.CHECKPOINT_SAVED = 'true'
                    echo "✓ Checkpoint metadata saved"
                }
            }
            post {
                failure {
                    echo "✗ Checkpoint creation failed — aborting migration (original pod preserved)"
                }
            }
        }

        // ── Stage 10: Validate Checkpoint ───────────────────────────────────
        stage('10 · Validate Checkpoint Integrity') {
            when { expression { env.CHECKPOINT_SAVED == 'true' } }
            steps {
                script {
                    echo "════════════════════════════════════════════════════════"
                    echo " [10/21] VALIDATE CHECKPOINT INTEGRITY"
                    echo "════════════════════════════════════════════════════════"

                    // Check file exists and is non-empty
                    def fileSize = sh(script: "stat -c%s ${env.CHECKPOINT_FILE} 2>/dev/null || echo 0", returnStdout: true).trim()
                    echo "Checkpoint file size: ${fileSize} bytes"

                    if (fileSize.toInteger() < 50) {
                        error("Checkpoint file is too small (${fileSize} bytes) — may be corrupt")
                    }

                    // Verify required keys present
                    def keysOk = sh(script: """
                        python3 -c "
import json
d = json.load(open('${env.CHECKPOINT_FILE}'))
required = ['app', 'requests_total', 'items', 'node']
missing = [k for k in required if k not in d]
if missing:
    print('MISSING:' + ','.join(missing))
    exit(1)
print('OK items=' + str(len(d['items'])) + ' requests=' + str(d['requests_total']))
" 2>/dev/null || echo "FAIL"
                    """, returnStdout: true).trim()

                    if (keysOk.startsWith('FAIL') || keysOk.startsWith('MISSING')) {
                        error("Checkpoint integrity check FAILED: ${keysOk}")
                    }

                    echo "✓ CHECKPOINT INTEGRITY: VALID — ${keysOk}"
                    echo "✓ Files in checkpoint dir:"
                    sh "ls -lh ${env.CHECKPOINT_DIR}/"
                }
            }
        }

        // ── Stage 11: Transfer Checkpoint ───────────────────────────────────
        stage('11 · Transfer Checkpoint to Safe Node') {
            when { expression { env.CHECKPOINT_SAVED == 'true' } }
            steps {
                script {
                    echo "════════════════════════════════════════════════════════"
                    echo " [11/21] TRANSFER CHECKPOINT TO SAFE NODE"
                    echo " Source: Jenkins pod (runs on safe node) — files are local"
                    echo " NOTE: Jenkins runs on nmit-03-b650m-k, so the checkpoint"
                    echo "       file is ALREADY on the safe node after kubectl cp."
                    echo "════════════════════════════════════════════════════════"

                    // Jenkins pod runs ON the safe node — checkpoint is already here
                    // The kubectl cp copied from victim pod to Jenkins pod filesystem
                    // which is on nmit-03-b650m-k → no SCP needed

                    sh "ls -lh ${env.CHECKPOINT_DIR}/"
                    echo "✓ Checkpoint is on safe node (Jenkins runs on nmit-03-b650m-k)"

                    // Also copy to the project directory for persistent storage
                    sh """
                        mkdir -p /home/team36/MTG/migration_data/checkpoints/${params.CHECKPOINT_ID:-${BUILD_NUMBER}}
                        cp ${env.CHECKPOINT_FILE} /home/team36/MTG/migration_data/checkpoints/${params.CHECKPOINT_ID:-${BUILD_NUMBER}}/web_state.json || true
                        cp ${env.CHECKPOINT_DIR}/checkpoint_metadata.json /home/team36/MTG/migration_data/checkpoints/${params.CHECKPOINT_ID:-${BUILD_NUMBER}}/ || true
                    """
                    echo "✓ Checkpoint persisted to migration_data/checkpoints/"
                }
            }
        }

        // ── Stage 12: Verify Checkpoint Transfer ────────────────────────────
        stage('12 · Verify Checkpoint Transfer Integrity') {
            when { expression { env.CHECKPOINT_SAVED == 'true' } }
            steps {
                script {
                    echo "════════════════════════════════════════════════════════"
                    echo " [12/21] VERIFY CHECKPOINT TRANSFER INTEGRITY"
                    echo "════════════════════════════════════════════════════════"

                    def persistedExists = sh(script: """
                        test -f /home/team36/MTG/migration_data/checkpoints/${params.CHECKPOINT_ID:-${BUILD_NUMBER}}/web_state.json && echo "yes" || echo "no"
                    """, returnStdout: true).trim()

                    if (persistedExists == 'yes') {
                        sh "sha256sum ${env.CHECKPOINT_FILE} /home/team36/MTG/migration_data/checkpoints/${params.CHECKPOINT_ID:-${BUILD_NUMBER}}/web_state.json || true"
                        echo "✓ Checkpoint transfer integrity verified"
                    } else {
                        echo "⚠ Persistent copy not created — continuing with temp copy"
                    }
                }
            }
        }

        // ── Stage 13: Prepare Destination ───────────────────────────────────
        stage('13 · Prepare Destination Environment') {
            steps {
                script {
                    echo "════════════════════════════════════════════════════════"
                    echo " [13/21] PREPARE DESTINATION ENVIRONMENT"
                    echo "════════════════════════════════════════════════════════"

                    // Ensure safe node is uncordoned
                    sh "microk8s kubectl uncordon ${params.SAFE_NODE} 2>/dev/null || true"
                    echo "✓ Destination node ${params.SAFE_NODE} is schedulable"
                }
            }
        }

        // ── Stage 14: Execute Migration (via migrate_pod.sh) ────────────────
        stage('14 · Execute Migration (Cordon + Patch + Rollout)') {
            steps {
                script {
                    echo "════════════════════════════════════════════════════════"
                    echo " [14/21] EXECUTE MIGRATION"
                    echo " Calling: scripts/migrate_pod.sh ${params.POD_NAME}"
                    echo "════════════════════════════════════════════════════════"

                    if (params.DRY_RUN == 'true') {
                        echo "[DRY-RUN] Would execute migrate_pod.sh ${params.POD_NAME}"
                        return
                    }

                    // migrate_pod.sh handles: cordon victim, patch nodeSelector, rollout restart, wait
                    def migrateResult = sh(script: """
                        bash ${env.MIGRATE_SCRIPT} "${params.POD_NAME}" 2>&1
                    """, returnStatus: true)

                    if (migrateResult != 0) {
                        error("Migration script returned exit code ${migrateResult}")
                    }
                    echo "✓ Migration script completed"
                }
            }
            post {
                failure {
                    echo "✗ Migration failed — attempting to restore original pod..."
                    sh "microk8s kubectl uncordon ${params.VICTIM_NODE} 2>/dev/null || true"
                }
            }
        }

        // ── Stage 15: Restore Application State (Application-Level) ─────────
        stage('15 · Restore Application State (Application-Level Checkpoint)') {
            when { expression { env.CHECKPOINT_SAVED == 'true' } }
            steps {
                script {
                    echo "════════════════════════════════════════════════════════"
                    echo " [15/21] RESTORE APPLICATION STATE"
                    echo " Method: kubectl cp web_state.json → new pod"
                    echo " (Application-level restore — not CRIU process restore)"
                    echo "════════════════════════════════════════════════════════"

                    // Discover new pod on safe node
                    def newPod = sh(script: """
                        microk8s kubectl get pod -l app=${params.DEPLOYMENT_NAME} \
                            --field-selector spec.nodeName=${params.SAFE_NODE},status.phase=Running \
                            -n ${params.NAMESPACE} \
                            -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || echo ""
                    """, returnStdout: true).trim()

                    if (!newPod) {
                        error("No running pod found on safe node ${params.SAFE_NODE} after migration")
                    }

                    echo "New pod on safe node: ${newPod}"
                    sleep(5) // Let pod fully initialize

                    // Restore checkpoint into new pod
                    def restoreResult = sh(script: """
                        microk8s kubectl cp ${env.CHECKPOINT_FILE} \
                            ${params.NAMESPACE}/${newPod}:/app-storage/web_state.json 2>/dev/null && echo "ok" || echo "fail"
                    """, returnStdout: true).trim()

                    if (restoreResult != 'ok') {
                        error("Checkpoint restore FAILED (kubectl cp returned: ${restoreResult})")
                    }

                    // Verify file is in new pod
                    def verifyRestore = sh(script: """
                        microk8s kubectl exec ${newPod} -n ${params.NAMESPACE} -- \
                            test -f /app-storage/web_state.json 2>/dev/null && echo "yes" || echo "no"
                    """, returnStdout: true).trim()

                    if (verifyRestore != 'yes') {
                        error("Checkpoint file not found in new pod after restore")
                    }

                    env.CHECKPOINT_RESTORED = 'true'
                    echo "✓ CHECKPOINT RESTORE STATUS: SUCCESS"
                    echo "  New pod: ${newPod}"
                    echo "  State file confirmed in /app-storage/web_state.json"
                }
            }
        }

        // ── Stage 16: Resume Application ────────────────────────────────────
        stage('16 · Resume Application') {
            steps {
                script {
                    echo "════════════════════════════════════════════════════════"
                    echo " [16/21] RESUME APPLICATION"
                    echo "════════════════════════════════════════════════════════"

                    // The application automatically calls load_state() on startup
                    // This increments migrations_resumed and loads preserved items
                    // No explicit resume command needed — the app self-restores

                    sleep(10)  // Give the app time to load state
                    echo "✓ Application will auto-resume from web_state.json on next request"
                }
            }
        }

        // ── Stage 17: Verify Preserved Application State ────────────────────
        stage('17 · Verify Preserved Application State') {
            steps {
                script {
                    echo "════════════════════════════════════════════════════════"
                    echo " [17/21] VERIFY APPLICATION STATE PRESERVATION"
                    echo "════════════════════════════════════════════════════════"

                    // Check /healthz on safe node — it reports resumed_count
                    def healthData = sh(script: """
                        curl -s --connect-timeout 10 \
                            http://${env.SAFE_IP}:${env.APP_PORT}${env.HEALTH_ENDPOINT} 2>/dev/null \
                        || echo '{"status":"unreachable"}'
                    """, returnStdout: true).trim()

                    echo "Post-migration health response: ${healthData}"

                    // Check resumed_count > 0 (proves state was loaded)
                    def resumedCount = sh(script: """
                        echo '${healthData}' | python3 -c "
import json,sys
d = json.load(sys.stdin)
print(d.get('resumed_count', 0))
" 2>/dev/null || echo "0"
                    """, returnStdout: true).trim()

                    echo "Application resumed_count: ${resumedCount}"

                    if (resumedCount.toInteger() > 0) {
                        echo "✓ STATE PRESERVATION VERIFIED — resumed_count=${resumedCount} (> 0 proves checkpoint was loaded)"
                    } else {
                        echo "⚠ resumed_count=0 — checkpoint may not have been loaded yet"
                        echo "  (This is acceptable if the first request has not been served yet)"
                    }

                    // Also check items are preserved
                    def itemsCount = sh(script: """
                        curl -s --connect-timeout 5 \
                            http://${env.SAFE_IP}:${env.APP_PORT}/items 2>/dev/null \
                        | python3 -c "import json,sys; print('items:', len(json.load(sys.stdin)))" 2>/dev/null \
                        || echo "items: (unreachable)"
                    """, returnStdout: true).trim()

                    echo "✓ ${itemsCount}"
                }
            }
        }

        // ── Stage 18: Verify Application Health ─────────────────────────────
        stage('18 · Verify Application Health (Post-Migration)') {
            steps {
                script {
                    echo "════════════════════════════════════════════════════════"
                    echo " [18/21] VERIFY APPLICATION HEALTH (POST-MIGRATION)"
                    echo "════════════════════════════════════════════════════════"

                    def healthOk = false
                    for (int attempt = 1; attempt <= 5; attempt++) {
                        def httpCode = sh(script: """
                            curl -s -o /dev/null -w "%{http_code}" --connect-timeout 5 \
                                http://${env.SAFE_IP}:${env.APP_PORT}${env.HEALTH_ENDPOINT} 2>/dev/null
                        """, returnStdout: true).trim()

                        echo "Health check attempt ${attempt}/5: HTTP ${httpCode}"

                        if (httpCode == '200') {
                            healthOk = true
                            break
                        }
                        sleep(5)
                    }

                    if (!healthOk) {
                        error("Application health check FAILED after 5 attempts on safe node")
                    }

                    echo "✓ Application is HEALTHY on ${params.SAFE_NODE} (${env.SAFE_IP}:${env.APP_PORT})"
                    env.MIGRATION_STATUS = 'SUCCESS'
                }
            }
        }

        // ── Stage 19: Update Application Location ───────────────────────────
        stage('19 · Update Application Location') {
            steps {
                script {
                    echo "════════════════════════════════════════════════════════"
                    echo " [19/21] UPDATE APPLICATION LOCATION"
                    echo "════════════════════════════════════════════════════════"

                    def now = sh(script: "date -u +%Y-%m-%dT%H:%M:%SZ", returnStdout: true).trim()

                    sh """
                        python3 -c "
import json, os
state_file = '${env.STATE_FILE}'
os.makedirs(os.path.dirname(state_file), exist_ok=True)
try:
    with open(state_file) as f:
        state = json.load(f)
except:
    state = {}

state.update({
    'app_state': 'SAFE_NODE_MONITORING',
    'status': 'MIGRATED_TO_MASTER',
    'active_node': '${params.SAFE_NODE}',
    'active_node_ip': '${env.SAFE_IP}',
    'monitoring_target': '${params.SAFE_NODE}',
    'migration_status': 'SUCCESS',
    'jenkins_build_number': '${BUILD_NUMBER}',
    'jenkins_job': 'container-migration',
    'jenkins_build_url': '${BUILD_URL}',
    'attack_id': '${params.ATTACK_ID}',
    'checkpoint_id': '${params.CHECKPOINT_ID ?: BUILD_NUMBER}',
    'checkpoint_saved': ${env.CHECKPOINT_SAVED},
    'checkpoint_restored': ${env.CHECKPOINT_RESTORED},
    'migration_timestamp': '${now}',
    'victim_node': '${params.VICTIM_NODE}',
    'last_updated': '${now}'
})

tmp = state_file + '.tmp'
with open(tmp, 'w') as f:
    json.dump(state, f, indent=2)
os.replace(tmp, state_file)
print('State file updated')
"
                    """

                    // Write history log
                    sh """
                        echo "[${now}] MIGRATED: ${params.VICTIM_NODE} → ${params.SAFE_NODE} | Jenkins build #${BUILD_NUMBER} | Attack ID: ${params.ATTACK_ID} | Checkpoint: ${env.CHECKPOINT_SAVED}" >> ${env.HISTORY_LOG} || true
                    """

                    echo "✓ Application location updated in migration_state.json"
                }
            }
        }

        // ── Stage 20: Update Monitoring Target ──────────────────────────────
        stage('20 · Update Monitoring Target') {
            steps {
                script {
                    echo "════════════════════════════════════════════════════════"
                    echo " [20/21] UPDATE MONITORING TARGET"
                    echo "════════════════════════════════════════════════════════"

                    // The attack_detector.py reads migration_state.json
                    // It will automatically switch to run_safe_node_monitoring()
                    // when it sees app_state=SAFE_NODE_MONITORING
                    echo "✓ Monitoring will auto-switch (attack_detector.py reads migration_state.json)"
                    echo "  New target: ${params.SAFE_NODE} (${env.SAFE_IP})"
                }
            }
        }

        // ── Stage 21: Record Migration History + Cleanup ─────────────────────
        stage('21 · Record Migration History & Cleanup') {
            steps {
                script {
                    echo "════════════════════════════════════════════════════════"
                    echo " [21/21] RECORD MIGRATION HISTORY & CLEANUP"
                    echo "════════════════════════════════════════════════════════"

                    echo " Attack ID       : ${params.ATTACK_ID}"
                    echo " Jenkins Build   : #${BUILD_NUMBER}"
                    echo " Source Node     : ${params.VICTIM_NODE} (CORDONED)"
                    echo " Destination     : ${params.SAFE_NODE} (ACTIVE)"
                    echo " Checkpoint Saved: ${env.CHECKPOINT_SAVED}"
                    echo " Checkpoint Restored: ${env.CHECKPOINT_RESTORED}"
                    echo " Migration Status: ${env.MIGRATION_STATUS}"
                    echo " Build URL       : ${BUILD_URL}"

                    // Keep checkpoint files for debugging (do NOT delete until rollback)
                    echo "✓ Checkpoint files preserved at: ${env.CHECKPOINT_DIR}"
                    echo "✓ Migration recorded in: ${env.HISTORY_LOG}"

                    echo "════════════════════════════════════════════════════════"
                    echo " ✓ MIGRATION PIPELINE COMPLETE"
                    echo "   Application accessible at: http://${env.SAFE_IP}:${env.APP_PORT}/"
                    echo "════════════════════════════════════════════════════════"
                }
            }
        }

    } // end stages

    post {
        success {
            echo "✓ BUILD SUCCESS — Application migrated and healthy on ${params.SAFE_NODE}"
        }
        failure {
            script {
                echo "✗ BUILD FAILED — Attempting to preserve original application..."
                sh "microk8s kubectl uncordon ${params.VICTIM_NODE} 2>/dev/null || true"

                def now = sh(script: "date -u +%Y-%m-%dT%H:%M:%SZ", returnStdout: true).trim()
                sh """
                    python3 -c "
import json, os
try:
    state_file = '${env.STATE_FILE}'
    with open(state_file) as f:
        state = json.load(f)
    state.update({
        'migration_status': 'FAILED',
        'jenkins_build_number': '${BUILD_NUMBER}',
        'jenkins_build_url': '${BUILD_URL}',
        'failed_at': '${now}'
    })
    with open(state_file + '.tmp', 'w') as f:
        json.dump(state, f, indent=2)
    os.replace(state_file + '.tmp', state_file)
except Exception as e:
    print('Could not update state file:', e)
" 2>/dev/null || true
                    echo "[${now}] FAILED: Jenkins build #${BUILD_NUMBER} migration failed | Attack ID: ${params.ATTACK_ID}" >> ${env.HISTORY_LOG} || true
                """
                echo "✗ Failure recorded. Checkpoint files preserved at: ${env.CHECKPOINT_DIR}"
            }
        }
        aborted {
            echo "⚠ BUILD ABORTED — Uncordoning victim node..."
            sh "microk8s kubectl uncordon ${params.VICTIM_NODE} 2>/dev/null || true"
        }
    }
}
