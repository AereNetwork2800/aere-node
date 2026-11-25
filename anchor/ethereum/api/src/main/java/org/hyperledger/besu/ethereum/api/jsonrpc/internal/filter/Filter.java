/*
 * Copyright ConsenSys AG.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on
 * an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Modifications Copyright contributors to the Aere Network.
 *
 * This file was modified by contributors to the Aere Network, as required by section 4(b) of the
 * Apache License 2.0. The copyright header above is the upstream one and is left exactly as it was
 * found, as section 4(c) requires. The change itself is in patches/0013-aere-pq-fleet-2m-upstream-fixes.patch.
 */
package org.hyperledger.besu.ethereum.api.jsonrpc.internal.filter;

import java.time.Duration;
import java.time.Instant;

import com.google.common.annotations.VisibleForTesting;

abstract class Filter {

  private final String id;
  private final Duration expireDuration;
  private Instant expireTime;

  Filter(final String id, final Duration expireDuration) {
    this.id = id;
    this.expireDuration = expireDuration;
    resetExpireTime();
  }

  String getId() {
    return id;
  }

  void resetExpireTime() {
    this.expireTime = Instant.now().plus(expireDuration);
  }

  boolean isExpired() {
    return Instant.now().isAfter(expireTime);
  }

  @VisibleForTesting
  void setExpireTime(final Instant expireTime) {
    this.expireTime = expireTime;
  }

  @VisibleForTesting
  Instant getExpireTime() {
    return expireTime;
  }
}
