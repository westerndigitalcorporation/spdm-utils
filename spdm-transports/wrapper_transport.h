// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2022, Western Digital Corporation or its affiliates.

// Hardware/system headers used by the transport backends. These are
// bound separately from the libspdm headers (libspdm-sys).

#ifdef PCI
#include <pci/pci.h>
#endif //PCI

#ifdef NVME
#include <libnvme.h>
#endif // NVME

#ifdef SCSI
#include <scsi/scsi.h>
#include <scsi/sg.h>
#endif //SCSI
